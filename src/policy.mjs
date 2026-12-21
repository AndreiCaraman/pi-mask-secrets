/**
 * src/policy.mjs — pure policy tables and span algebra for the privacy gate.
 *
 * No I/O and no module state. Model windowing deliberately does NOT live here:
 * src/pii.mjs owns the token-window logic, and the extension passes the whole
 * text to it once.
 */

/* ------------------------------------------------------------------ *
 * Token vocabulary (shared with src/map.mjs)
 * ------------------------------------------------------------------ */

const TOKEN_RE_SOURCE = String.raw`\[(?:SECRET|PERSON|EMAIL|PHONE|ADDRESS|ACCOUNT_NUMBER|DATE|URL|OTHER_PII)_\d+\]`;

function tokenRegex() {
  return new RegExp(TOKEN_RE_SOURCE, "g");
}

/** Unique token strings found in `text` (empty array when there are none). */
export function findTokens(text) {
  const out = new Set();
  for (const m of String(text ?? "").matchAll(tokenRegex())) out.add(m[0]);
  return [...out];
}

/** Reason string returned by the tool_call gate. */
export const UNMAPPED_TOKEN_REASON = "unresolved privacy token would be written or executed locally";

/* ------------------------------------------------------------------ *
 * Confidence policy (betterleaks only)
 * ------------------------------------------------------------------ */

const MASKABLE_CONFIDENCE = Object.freeze(new Set(["medium", "high"]));

export function isMaskableConfidence(confidence) {
  return MASKABLE_CONFIDENCE.has(String(confidence ?? "").toLowerCase());
}

function confidenceRank(confidence) {
  const c = String(confidence ?? "").toLowerCase();
  return c === "high" ? 3 : c === "medium" ? 2 : c === "low" ? 1 : 0;
}

/** Threshold on the gv model score; labels are reporting metadata only. */
export const MASK_MIN_MODEL_SCORE = 0.5;

export function scoreToConfidence(score) {
  const n = Number(score);
  if (!Number.isFinite(n)) return "medium";
  if (n >= 0.9) return "high";
  if (n >= 0.6) return "medium";
  return "low";
}

/* ------------------------------------------------------------------ *
 * Category policy: model label -> TokenMap category
 * ------------------------------------------------------------------ */

const PII_LABELS = Object.freeze({
  private_person: { token: "PERSON", mask: true },
  private_email: { token: "EMAIL", mask: true },
  private_phone: { token: "PHONE", mask: true },
  private_address: { token: "ADDRESS", mask: true },
  account_number: { token: "ACCOUNT_NUMBER", mask: true },
  secret: { token: "SECRET", mask: true },

  private_url: { token: "URL", mask: false },
  private_date: { token: "DATE", mask: false },
  other_pii: { token: "OTHER_PII", mask: false },
});

const LABEL_ALIASES = Object.freeze({
  person: "private_person",
  name: "private_person",
  private_name: "private_person",
  per: "private_person",
  email: "private_email",
  private_mail: "private_email",
  phone: "private_phone",
  private_telephone: "private_phone",
  telephone: "private_phone",
  address: "private_address",
  private_addr: "private_address",
  location: "private_address",
  account: "account_number",
  accountnumber: "account_number",
  credit_card: "account_number",
  credit_card_number: "account_number",
  password: "secret",
  credential: "secret",
  api_key: "secret",
  url: "private_url",
  date: "private_date",
  misc: "other_pii",
});

export function piiPolicy(label) {
  if (!label) return null;
  let key = String(label).trim().toLowerCase();
  key = key.replace(/^[bi]-/, "").replace(/\s+/g, "_");
  if (PII_LABELS[key]) return PII_LABELS[key];
  const alias = LABEL_ALIASES[key];
  if (alias && PII_LABELS[alias]) return PII_LABELS[alias];
  if (PII_LABELS[`private_${key}`]) return PII_LABELS[`private_${key}`];
  if (key.startsWith("private_") && PII_LABELS[key.slice(8)]) return PII_LABELS[key.slice(8)];
  return null;
}

/* ------------------------------------------------------------------ *
 * Span algebra
 * ------------------------------------------------------------------ */

function overlaps(a, b) {
  return a.start < b.end && b.start < a.end;
}

const SOURCE_PRIORITY = Object.freeze({ secrets: 0, checksums: 1, model: 2 });

function sourcePriority(span) {
  const rank = SOURCE_PRIORITY[String(span?.source ?? "")];
  return Number.isFinite(rank) ? rank : 3;
}

function spanSortKey(span) {
  return [
    sourcePriority(span),
    -confidenceRank(span.confidence),
    -(Number.isFinite(span.score) ? span.score : 0),
    -(span.end - span.start),
    span.start,
  ];
}

function compareSpans(a, b) {
  const ka = spanSortKey(a);
  const kb = spanSortKey(b);
  for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i]) return ka[i] - kb[i];
  return 0;
}

/**
 * Collapse duplicate/adjacent spans from overlapping model windows. The model is
 * the only caller that can produce duplicates (src/pii.mjs windows internally).
 */
function mergeSameRuleSpans(spans = [], { maxGap = 2 } = {}) {
  const groups = new Map();
  for (const raw of spans) {
    if (!raw) continue;
    const key = `${raw.category}|${raw.ruleId ?? ""}|${raw.source ?? ""}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(raw);
  }
  const merged = [];
  for (const group of groups.values()) {
    group.sort((a, b) => a.start - b.start || a.end - b.end);
    let cur = null;
    for (const s of group) {
      if (!cur) {
        cur = { ...s };
        continue;
      }
      if (s.start <= cur.end + maxGap) {
        cur.end = Math.max(cur.end, s.end);
        cur.start = Math.min(cur.start, s.start);
        if (confidenceRank(s.confidence) > confidenceRank(cur.confidence)) cur.confidence = s.confidence;
        if (Number(s.score ?? 0) > Number(cur.score ?? 0)) cur.score = s.score;
      } else {
        merged.push(cur);
        cur = { ...s };
      }
    }
    if (cur) merged.push(cur);
  }
  return merged;
}

/** Deterministic, non-overlapping spans ordered by start. */
export function resolveSpans(spans = [], { maxGap = 2 } = {}) {
  const valid = [];
  for (const s of spans) {
    if (!s) continue;
    const start = Number(s.start);
    const end = Number(s.end);
    if (!Number.isFinite(start) || !Number.isFinite(end)) continue;
    if (start < 0 || end <= start) continue;
    valid.push({ ...s, start, end });
  }
  const merged = mergeSameRuleSpans(valid, { maxGap });
  const accepted = [];
  const pool = [...merged].sort(compareSpans);
  for (const cand of pool) {
    if (accepted.some((a) => overlaps(a, cand))) continue;
    accepted.push(cand);
  }
  return accepted.sort((a, b) => a.start - b.start);
}

export function applyReplacements(text, replacements = []) {
  const src = String(text ?? "");
  if (!replacements.length) return src;
  const sorted = [...replacements].sort((a, b) => b.start - a.start);
  let out = src;
  let guard = Number.POSITIVE_INFINITY;
  for (const r of sorted) {
    if (!r || typeof r.replacement !== "string") continue;
    if (r.start < 0 || r.end > src.length || r.end <= r.start) continue;
    if (r.end > guard) continue;
    out = out.slice(0, r.start) + r.replacement + out.slice(r.end);
    guard = r.start;
  }
  return out;
}

/* ------------------------------------------------------------------ *
 * Message-shape and tool policy
 * ------------------------------------------------------------------ */

/**
 * Only user, toolResult and assistant text blocks are masked. System prompts,
 * custom roles, thinking blocks, images and every non-text payload field are
 * deliberately out of scope (documented in README.md).
 */
export function shouldMaskRole(role) {
  return role === "user" || role === "toolResult" || role === "assistant";
}

export const WRITE_TOOL_NAMES = Object.freeze(
  new Set([
    "write",
    "edit",
    "multiedit",
    "multi_edit",
    "apply_patch",
    "patch",
    "str_replace",
    "notebook_edit",
    "create_file",
    "insert",
  ]),
);

export const SHELL_TOOL_NAMES = Object.freeze(
  new Set(["bash", "powershell", "pwsh", "shell", "terminal", "exec", "run_command", "execute", "execute_command", "cmd", "sh", "zsh"]),
);

/** Tools whose arguments can write or execute locally: unresolved placeholders are blocked. */
export const LOCAL_ACTION_TOOL_NAMES = Object.freeze(new Set([...WRITE_TOOL_NAMES, ...SHELL_TOOL_NAMES]));

/* ------------------------------------------------------------------ *
 * Runtime configuration (extension-root config.json)
 * ------------------------------------------------------------------ */

const CONFIG_DEFAULTS = Object.freeze({
  enabled: false,
  ortThreads: 8,
});

function clampInt(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(n)));
}

/** Coerce config.json into the supported shape. Unknown keys are ignored. */
export function normalizeConfig(raw) {
  const input = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  return {
    enabled: input.enabled === true,
    ortThreads: clampInt(input.ortThreads, 1, 64, CONFIG_DEFAULTS.ortThreads),
  };
}

/* ------------------------------------------------------------------ *
 * Display helpers
 * ------------------------------------------------------------------ */

export function truncate(value, max = 40) {
  const s = String(value ?? "");
  if (s.length <= max) return s;
  return `${s.slice(0, Math.max(0, max - 1))}…`;
}

export function fmtCount(n) {
  const v = Number(n) || 0;
  return v.toLocaleString("en-US");
}
