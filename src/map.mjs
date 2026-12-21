/**
 * src/map.mjs — reversible token <-> value map (no pi dependency).
 *
 * Values are replaced by stable tokens such as `[SECRET_1]` or `[EMAIL_3]`
 * before text leaves the machine; `restore()` puts them back. The map lives
 * only in memory and is never serialised.
 */

const TOKEN_RE = /\[[A-Z][A-Z0-9_]*_\d+\]/g;

const sanitizeCategory = (category) =>
  String(category).toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "OTHER";

const CATEGORY_ALIASES = new Map([
  ["PRIVATE_PERSON", "PERSON"],
  ["PRIVATE_EMAIL", "EMAIL"],
  ["PRIVATE_PHONE", "PHONE"],
  ["PRIVATE_ADDRESS", "ADDRESS"],
  ["PRIVATE_URL", "URL"],
  ["PRIVATE_DATE", "DATE"],
  ["ACCOUNT_NUMBER", "ACCOUNT_NUMBER"],
  ["SECRET", "SECRET"],
  ["OTHER_PII", "OTHER_PII"],
  ["PERSON", "PERSON"],
  ["EMAIL", "EMAIL"],
  ["PHONE", "PHONE"],
  ["ADDRESS", "ADDRESS"],
  ["DATE", "DATE"],
  ["URL", "URL"],
]);

const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export class TokenMap {
  /** @param {string} [sessionId] opaque id retained for debugging */
  constructor(sessionId = "") {
    this.sessionId = String(sessionId ?? "");
    this._byToken = new Map();
    this._byValue = new Map();
    this._counters = new Map();
  }

  tokenFor(category, value) {
    if (typeof value !== "string" || value.length === 0) {
      throw new TypeError("tokenFor(category, value): value must be a non-empty string");
    }
    if (typeof category !== "string" || category.length === 0) {
      throw new TypeError("tokenFor(category, value): category must be a non-empty string");
    }
    const cat = CATEGORY_ALIASES.get(sanitizeCategory(category)) ?? sanitizeCategory(category);
    const key = `${cat}\u0000${value}`;
    const existing = this._byValue.get(key);
    if (existing) return existing;

    const n = (this._counters.get(cat) ?? 0) + 1;
    this._counters.set(cat, n);
    const token = `[${cat}_${n}]`;
    this._byToken.set(token, value);
    this._byValue.set(key, token);
    return token;
  }

  restore(text) {
    if (typeof text !== "string" || this._byToken.size === 0) return text;
    const tokens = [...this._byToken.keys()].sort((a, b) => b.length - a.length);
    const re = new RegExp(tokens.map(escapeRegExp).join("|"), "g");
    return text.replace(re, (m) => this._byToken.get(m) ?? m);
  }

  hasUnmappedTokens(text) {
    if (typeof text !== "string") return [];
    const seen = new Set();
    const out = [];
    for (const m of text.match(TOKEN_RE) ?? []) {
      if (this._byToken.has(m) || seen.has(m)) continue;
      seen.add(m);
      out.push(m);
    }
    return out;
  }
}
