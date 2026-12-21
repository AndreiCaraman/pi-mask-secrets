/**
 * secrets.mjs — betterleaks secret scanner wrapper (no pi dependency).
 *
 * Verified semantics of betterleaks 1.9.0 (see vendor/CHECKSUMS.txt):
 *   StartColumn / EndColumn are 1-based *byte* columns within their line, EndColumn is
 *   inclusive, lines are LF-separated. Therefore:
 *       text.slice(matchStart, matchEnd) === Match      (always)
 *   JS strings are UTF-16, so every byte offset is converted to a UTF-16 index here.
 *
 * Public API:
 *   scanSecrets(text) -> Promise<Array<{ruleId, category, start, end, value, confidence}>>
 *
 * `start`/`end` delimit the *secret* substring when betterleaks reports a Secret strictly
 * inside Match (e.g. generic-password: Match = `password = "hunter2"`, Secret = `hunter2`);
 * they delimit Match otherwise. Extra diagnostic fields (matchStart/matchEnd/match/secretSpan)
 * are also returned — additive only, safe for consumers that ignore them.
 *
 * Errors are thrown (fail closed) as BetterleaksError / OffsetInvariantError.
 */

import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const DEFAULT_BIN = fileURLToPath(new URL('../vendor/betterleaks', import.meta.url));
export const HARD_TIMEOUT_MS = 5000;
const MAX_BUFFER = 64 * 1024 * 1024;
const MAX_STDERR = 1024 * 1024;
/** Bounded process concurrency: the context path must never fork an unbounded fan-out. */
export const MAX_CONCURRENT = 2;
/** betterleaks' catch-all credential rules only fire at `low`. A privacy gate must not miss them. */
const CONFIDENCE = 'low';

const CATEGORY_SECRET = 'SECRET';
const CATEGORY_ACCOUNT_NUMBER = 'ACCOUNT_NUMBER';

/**
 * betterleaks 1.9.0 ships 463 rules and none detect card / bank account numbers, so
 * ACCOUNT_NUMBER currently has no producers. The patterns are kept so a custom rule pack
 * (or a future betterleaks version) maps correctly instead of degrading to SECRET.
 */
const ACCOUNT_NUMBER_RULE_PATTERNS = [
  /(^|[-_.])(credit|payment|debit)?[-_.]?cards?([-_.]|$)/i,
  /\bpan\b|primary[-_]account[-_]number/i,
  /\biban\b/i,
  /bank[-_]?account/i,
  /\baccount[-_]?number\b/i,
  /\b(?:aba|routing|swift|bic)\b/i,
  /ssn|social[-_]security/i,
];

const RULE_CATEGORY_OVERRIDES = new Map([
  ['credit-card', CATEGORY_ACCOUNT_NUMBER],
  ['payment-card', CATEGORY_ACCOUNT_NUMBER],
  ['iban', CATEGORY_ACCOUNT_NUMBER],
  ['bank-account-number', CATEGORY_ACCOUNT_NUMBER],
]);

function categoryForRule(ruleId) {
  if (!ruleId) return CATEGORY_SECRET;
  if (RULE_CATEGORY_OVERRIDES.has(ruleId)) return RULE_CATEGORY_OVERRIDES.get(ruleId);
  if (ACCOUNT_NUMBER_RULE_PATTERNS.some((re) => re.test(ruleId))) return CATEGORY_ACCOUNT_NUMBER;
  return CATEGORY_SECRET;
}

export class OffsetInvariantError extends Error {
  constructor(message, details) {
    super(message);
    this.name = 'OffsetInvariantError';
    this.details = details;
  }
}

export class BetterleaksError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'BetterleaksError';
    this.details = details;
  }
}

/* ------------------------------------------------------------------ */
/* low-level plumbing                                                  */
/* ------------------------------------------------------------------ */

/**
 * Replace unpaired UTF-16 surrogates with U+FFFD. `Buffer.from(s,'utf8')` does the same
 * replacement implicitly, but doing it explicitly keeps the byte<->char mapping in sync.
 * U+FFFD is one UTF-16 unit, so offsets stay valid for the original string too.
 */
export function sanitizeText(text) {
  if (!/[\uD800-\uDFFF]/.test(text)) return text;
  let out = '';
  let i = 0;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (d >= 0xdc00 && d <= 0xdfff) {
        out += text.slice(i, i + 2);
        i += 2;
        continue;
      }
      out += '\uFFFD';
      i += 1;
      continue;
    }
    if (c >= 0xdc00 && c <= 0xdfff) {
      out += '\uFFFD';
      i += 1;
      continue;
    }
    out += text[i];
    i += 1;
  }
  return out;
}

/** Line table: byte ranges (LF-separated) + the UTF-16 index where each line starts. */
function buildLineIndex(buf) {
  const lines = [];
  let byteStart = 0;
  let strStart = 0;
  for (;;) {
    const nl = buf.indexOf(0x0a, byteStart);
    const byteEnd = nl === -1 ? buf.length : nl + 1;
    lines.push({ byteStart, byteEnd, strStart });
    strStart += buf.subarray(byteStart, byteEnd).toString('utf8').length;
    if (nl === -1) break;
    byteStart = byteEnd;
  }
  return { buf, lines };
}

/**
 * Convert betterleaks' (1-based line, 1-based *byte* column) into a UTF-16 index.
 * `inclusive=true` treats the column as the last byte of the span.
 */
function positionToOffsets(index, line, column, { inclusive = false } = {}) {
  const { buf, lines } = index;
  if (!Number.isInteger(line) || line < 1 || line > lines.length) return null;
  if (!Number.isInteger(column) || column < 1) return null;
  const L = lines[line - 1];
  let byteOff = L.byteStart + (column - 1) + (inclusive ? 1 : 0);
  if (byteOff < L.byteStart) return null;
  if (byteOff > buf.length) byteOff = buf.length;
  const clamped = Math.min(byteOff, L.byteEnd);
  const charOff = L.strStart + buf.subarray(L.byteStart, clamped).toString('utf8').length;
  return { char: charOff, byte: byteOff };
}

/** All occurrences of `needle` in `haystack` (used to narrow Match -> Secret). */
function findAllOffsets(haystack, needle) {
  const out = [];
  if (needle.length === 0) return out;
  let from = 0;
  for (;;) {
    const i = haystack.indexOf(needle, from);
    if (i === -1) return out;
    out.push(i);
    from = i + 1;
    if (out.length > 8) return out;
  }
}

/**
 * Raw invocation. Exported for debugging/offset experiments; prefer scanSecrets().
 * Exit code 0 = clean, 1 = findings, anything else = error.
 */
/* ------------------------------------------------------------------ */
/* bounded concurrency + async subprocess                              */
/* ------------------------------------------------------------------ */

let activeScans = 0;
const scanWaiters = [];

function acquireScanSlot() {
  if (activeScans < MAX_CONCURRENT) {
    activeScans += 1;
    return Promise.resolve();
  }
  return new Promise((resolve) => scanWaiters.push(resolve));
}

function releaseScanSlot() {
  const next = scanWaiters.shift();
  if (next) next(); // hand the slot over without dropping the counter
  else activeScans -= 1;
}

/**
 * Internal raw invocation. Async by design: the extension's context hook must never
 * block Pi's event loop (the previous spawnSync implementation did).
 * Exit code 0 = clean, 1 = findings, anything else = error.
 */
async function runBetterleaks(text, opts = {}) {
  const { confidence = CONFIDENCE, timeoutMs = HARD_TIMEOUT_MS, extraArgs = [] } = opts;
  const bin = process.env.PRIVACY_GATE_BETTERLEAKS || DEFAULT_BIN;
  const args = ['--no-banner', 'stdin', '--report-format', 'json', '--report-path', '-', '--confidence', confidence];
  args.push(...extraArgs);

  await acquireScanSlot();
  try {
    return await new Promise((resolve, reject) => {
      let child;
      try {
        child = spawn(bin, args, { stdio: ['pipe', 'pipe', 'pipe'] });
      } catch (error) {
        reject(new BetterleaksError(`betterleaks failed to start: ${error.message}`, { bin }));
        return;
      }

      let settled = false;
      let timedOut = false;
      let tooLarge = false;
      let timer = null;
      const stdoutChunks = [];
      const stderrChunks = [];
      let stdoutBytes = 0;
      let stderrBytes = 0;

      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        fn(value);
      };
      const kill = () => {
        try {
          child.kill('SIGKILL');
        } catch {
          /* already gone */
        }
      };

      timer = setTimeout(() => {
        timedOut = true;
        kill();
        finish(reject, new BetterleaksError(`betterleaks timed out after ${timeoutMs}ms`, { timedOut: true, signal: 'SIGKILL', bin }));
      }, timeoutMs);

      child.on('error', (error) => {
        finish(reject, new BetterleaksError(`betterleaks failed: ${error.message}`, { bin }));
      });
      child.stdout.on('data', (chunk) => {
        if (settled) return;
        stdoutBytes += chunk.length;
        if (stdoutBytes > MAX_BUFFER) {
          tooLarge = true;
          kill();
          finish(reject, new BetterleaksError(`betterleaks output exceeded ${MAX_BUFFER} bytes`, { bin }));
          return;
        }
        stdoutChunks.push(chunk);
      });
      child.stderr.on('data', (chunk) => {
        if (stderrBytes >= MAX_STDERR) return;
        const room = MAX_STDERR - stderrBytes;
        stderrChunks.push(chunk.subarray(0, room));
        stderrBytes += Math.min(room, chunk.length);
      });
      child.on('close', (status, signal) => {
        if (settled) return;
        if (tooLarge) {
          finish(reject, new BetterleaksError(`betterleaks output exceeded ${MAX_BUFFER} bytes`, { bin }));
          return;
        }
        if (timedOut) {
          finish(reject, new BetterleaksError(`betterleaks timed out after ${timeoutMs}ms`, { timedOut: true, signal, bin }));
          return;
        }
        if (status !== 0 && status !== 1) {
          finish(
            reject,
            new BetterleaksError(`betterleaks exited ${status}`, {
              status,
              signal,
              stderr: Buffer.concat(stderrChunks).toString('utf8'),
              bin,
            }),
          );
          return;
        }
        const stdout = Buffer.concat(stdoutChunks).toString('utf8');
        let json;
        try {
          json = stdout.trim() === '' ? [] : JSON.parse(stdout);
        } catch {
          finish(
            reject,
            new BetterleaksError('betterleaks produced unparsable JSON', {
              stdout: stdout.slice(0, 2000),
              stderr: Buffer.concat(stderrChunks).toString('utf8'),
            }),
          );
          return;
        }
        if (!Array.isArray(json)) {
          finish(reject, new BetterleaksError('betterleaks report was not an array', { stdout: stdout.slice(0, 500) }));
          return;
        }
        finish(resolve, { status, json, stdout, stderr: Buffer.concat(stderrChunks).toString('utf8') });
      });

      // EPIPE is expected when the child dies early; the close/error handlers own the outcome.
      child.stdin.on('error', () => {});
      try {
        child.stdin.end(Buffer.from(text, 'utf8'));
      } catch (error) {
        kill();
        finish(reject, new BetterleaksError(`could not write to betterleaks: ${error.message}`, { bin }));
      }
    });
  } finally {
    releaseScanSlot();
  }
}

const pick = (obj, ...keys) => {
  for (const k of keys) if (obj[k] !== undefined) return obj[k];
  return undefined;
};

/** Normalise betterleaks' attribute tier onto the contract's low|medium|high. Unknown/absent -> medium (fail toward masking). */
function normalizeConfidence(raw) {
  const s = String(raw ?? '').toLowerCase().trim();
  if (s === 'low' || s === 'medium' || s === 'high') return s;
  if (/^(critical|very[-_ ]?high|high[-_ ]?entropy)$/.test(s)) return 'high';
  // moderate/med/info/unknown/absent all fail toward masking
  return 'medium';
}

/**
 * Scan `text` for secrets.
 *
 * @param {string} text
 * @param {{timeoutMs?: number}} [opts] optional; defaults are the production settings.
 * @returns {Promise<Array<{
 *   ruleId:string, category:'SECRET'|'ACCOUNT_NUMBER', start:number, end:number,
 *   value:string, confidence:'low'|'medium'|'high',
 *   matchStart:number, matchEnd:number, match:string, secretSpan:boolean
 * }>>} start/end are UTF-16 indices into `text`.
 */
export async function scanSecrets(text, opts = {}) {
  if (typeof text !== 'string') throw new TypeError('scanSecrets(text): text must be a string');
  // No spawn for empty / whitespace-only input.
  if (text.length === 0 || text.trim().length === 0) return [];
  const timeoutMs = opts.timeoutMs ?? HARD_TIMEOUT_MS;

  const safeText = sanitizeText(text);
  const buf = Buffer.from(safeText, 'utf8');
  const index = buildLineIndex(buf);
  const { status, json } = await runBetterleaks(safeText, { confidence: CONFIDENCE, timeoutMs });

  if (status === 0 && json.length === 0) return [];

  const findings = [];
  for (const raw of json) {
    const ruleId = String(pick(raw, 'RuleID', 'ruleId') ?? '');
    const startLine = Number(pick(raw, 'StartLine', 'startLine'));
    const endLine = Number(pick(raw, 'EndLine', 'endLine'));
    const startColumn = Number(pick(raw, 'StartColumn', 'startColumn'));
    const endColumn = Number(pick(raw, 'EndColumn', 'endColumn'));
    const match = String(pick(raw, 'Match', 'match') ?? '');
    const secret = String(pick(raw, 'Secret', 'secret') ?? '');
    const attributes = pick(raw, 'Attributes', 'attributes') ?? {};

    const s = positionToOffsets(index, startLine, startColumn);
    const e = positionToOffsets(index, endLine, endColumn, { inclusive: true });
    if (!s || !e || e.char < s.char) {
      throw new OffsetInvariantError('could not resolve finding offsets', {
        ruleId, startLine, startColumn, endLine, endColumn, match: match.slice(0, 120),
      });
    }

    const sliced = safeText.slice(s.char, e.char);
    if (sliced !== match) {
      throw new OffsetInvariantError(
        `offset invariant violated for ${ruleId}: text.slice(${s.char},${e.char}) !== Match`,
        { ruleId, computed: sliced.slice(0, 200), reported: match.slice(0, 200), startLine, startColumn, endLine, endColumn },
      );
    }

    // Narrow Match -> Secret. betterleaks does not publish Secret coordinates, so find it
    // by exact byte search *inside the verified Match span* and accept only a unique hit.
    let start = s.char;
    let end = e.char;
    let value = match;
    let secretSpan = false;
    if (secret.length > 0 && secret !== match) {
      const matchBuf = buf.subarray(s.byte, e.byte);
      const secretBuf = Buffer.from(secret, 'utf8');
      const hits = findAllOffsets(matchBuf, secretBuf);
      if (hits.length === 1) {
        const prefixChars = matchBuf.subarray(0, hits[0]).toString('utf8').length;
        const secretChars = secretBuf.toString('utf8').length;
        const candidateStart = s.char + prefixChars;
        const candidateEnd = candidateStart + secretChars;
        if (safeText.slice(candidateStart, candidateEnd) === secret) {
          start = candidateStart;
          end = candidateEnd;
          value = secret;
          secretSpan = true;
        }
      }
    }

    findings.push({
      ruleId,
      category: categoryForRule(ruleId),
      start,
      end,
      value,
      confidence: normalizeConfidence(pick(attributes, 'confidence', 'Confidence')),
      matchStart: s.char,
      matchEnd: e.char,
      match,
      secretSpan,
    });
  }

  findings.sort((a, b) => a.start - b.start || a.end - b.end || a.ruleId.localeCompare(b.ruleId));
  return findings;
}

export default scanSecrets;
