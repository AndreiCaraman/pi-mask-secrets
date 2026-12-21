/**
 * checksums.mjs — deterministic, checksum-gated identifier detection (no dependencies).
 *
 * This is the deterministic detector next to betterleaks (secrets) and the gv ONNX PII model. It
 * covers identifiers that have a *mathematical* validity proof (Luhn, mod-97, CF mod-26).
 * Deterministic precision is the point: no checksum, no finding.
 *
 * Public API:
 *   scanChecksummed(text, opts)
 *     -> Array<{label, start, end, value, kind, reason}>
 *
 * `start`/`end` are UTF-16 code-unit indices into the *original* string, `end` exclusive.
 * Every finding satisfies `text.slice(start, end) === value` (asserted internally).
 *
 * `label` uses the PII-Tracer-style category name shared with src/pii.mjs:
 *   'account_number' (card, iban, ssn, codice_fiscale)
 *
 * `opts`:
 *   kinds  Array<string>  subset of KINDS (default: all)
 *
 * Output is sorted by `start` and is guaranteed NON-OVERLAPPING.
 *
 * Note on offsets: JS string indices are UTF-16 code units. All scanners here operate on
 * `text[i]` / `charCodeAt(i)` of the original string, never on a normalised copy, so
 * non-ASCII text (including astral-plane characters) elsewhere in the string cannot
 * shift a reported offset.
 */

/** Detector kinds accepted by `opts.kinds`. Order is irrelevant to scanning. */
export const KINDS = Object.freeze([
  'card',
  'iban',
  'ssn',
  'codice_fiscale',
]);

/**
 * Card numbers that appear in vendor documentation, READMEs and test fixtures by design.
 * They are structurally valid (Luhn + issuer prefix), so they must be allow-listed or
 * every corpus of documentation would light up. Kept as a named constant on purpose.
 */
export const DOCUMENTATION_TEST_NUMBERS = Object.freeze([
  '4111111111111111', // Visa
  '4242424242424242', // Visa (Stripe docs)
  '5555555555554444', // Mastercard
  '378282246310005', // American Express
  '6011111111111117', // Discover
]);

/**
 * Prefix/extent fragments of the documentation numbers. With end-trimming enabled, a
 * fixture like "4242424242424242 2026" would otherwise surface "424242424242424" (a
 * 15-digit prefix that happens to satisfy Luhn). Suppress those together with the exact
 * numbers and with any longer window that starts with a full documentation number.
 */
const DOC_PREFIX_SET = new Set();
for (const n of DOCUMENTATION_TEST_NUMBERS) {
  for (let len = 13; len <= n.length; len++) DOC_PREFIX_SET.add(n.slice(0, len));
}

function isDocumentationNumber(digits) {
  if (DOC_PREFIX_SET.has(digits)) return true;
  for (const doc of DOCUMENTATION_TEST_NUMBERS) {
    if (digits.length > doc.length && digits.startsWith(doc)) return true;
  }
  return false;
}

const CATEGORY_BY_KIND = Object.freeze({
  card: 'account_number',
  iban: 'account_number',
  ssn: 'account_number',
  codice_fiscale: 'account_number',
});

const REASON_BY_KIND = Object.freeze({
  card: 'luhn',
  iban: 'mod97',
  ssn: 'ssn-range',
  codice_fiscale: 'mod26',
});

/** Higher wins when two findings overlap. */
const KIND_PRIORITY = Object.freeze({
  card: 5,
  iban: 4,
  codice_fiscale: 4,
  ssn: 3,
});

/** Thrown if an offset invariant is ever violated (a bug, never expected in practice). */
class ChecksumSpanError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ChecksumSpanError';
  }
}

// ---------------------------------------------------------------------------------------
// small character helpers (charCodeAt is measurably faster than regex for hot loops)
// ---------------------------------------------------------------------------------------

const isDigit = (c) => c >= 48 && c <= 57;
const isUpper = (c) => c >= 65 && c <= 90;
const isLower = (c) => c >= 97 && c <= 122;
const isAlnum = (c) => isDigit(c) || isUpper(c) || isLower(c);
/** [0-9A-Za-z_] — used for token-boundary checks so identifiers are never split. */
const isWord = (c) => isAlnum(c) || c === 95;

// ---------------------------------------------------------------------------------------
// findings
// ---------------------------------------------------------------------------------------

/**
 * Append one finding, deriving `value` from the original text and asserting the span.
 * Internal invariant: text.slice(start, end) === value exactly.
 *
 * @param {Array<object>} out
 * @param {string} text
 * @param {{kind:string,start:number,end:number,reason?:string}} spec
 */
function emit(out, text, { kind, start, end, reason }) {
  if (!(start >= 0 && end > start && end <= text.length)) {
    throw new ChecksumSpanError(`bad span for ${kind}: ${start}..${end} (len ${text.length})`);
  }
  const value = text.slice(start, end);
  if (value.length !== end - start || text.slice(start, end) !== value) {
    throw new ChecksumSpanError(`span/value mismatch for ${kind} at ${start}..${end}`);
  }
  const label = CATEGORY_BY_KIND[kind];
  if (!label) throw new ChecksumSpanError(`unknown kind ${kind}`);
  out.push({
    label,
    start,
    end,
    value,
    kind,
    reason: reason ?? REASON_BY_KIND[kind],
  });
}

/** Re-assert the public span invariant on the finished result set. */
function assertSpans(text, findings) {
  for (const f of findings) {
    if (text.slice(f.start, f.end) !== f.value) {
      throw new ChecksumSpanError(
        `offset invariant violated for ${f.kind} at ${f.start}..${f.end}: ` +
          `${JSON.stringify(text.slice(f.start, f.end))} !== ${JSON.stringify(f.value)}`,
      );
    }
  }
}

// ---------------------------------------------------------------------------------------
// 1. payment cards — Luhn + issuer prefix
// ---------------------------------------------------------------------------------------

function luhnValid(digits) {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** Issuer identification number sanity check. */
function issuerOk(d) {
  const p2 = (d.charCodeAt(0) - 48) * 10 + (d.charCodeAt(1) - 48);
  const p3 = p2 * 10 + (d.charCodeAt(2) - 48);
  const p4 = p3 * 10 + (d.charCodeAt(3) - 48);
  if (d.charCodeAt(0) === 52) return true; // Visa 4
  if (p2 >= 51 && p2 <= 55) return true; // Mastercard
  if (p4 >= 2221 && p4 <= 2720) return true; // Mastercard 2-series
  if (p2 === 34 || p2 === 37) return true; // Amex
  if (p4 === 6011 || p2 === 65 || (p3 >= 644 && p3 <= 649)) return true; // Discover
  if (p2 === 35) return true; // JCB
  if ((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38) return true; // Diners
  return false;
}

function cardIsValid(digits) {
  if (digits.length < 13 || digits.length > 19) return false;
  if (isDocumentationNumber(digits)) return false;
  // Repeated single digit: 4444 4444 4444 4444 is Luhn-valid and Visa-prefixed but is a
  // placeholder, never a real card.
  let allSame = true;
  for (let i = 1; i < digits.length; i++) {
    if (digits[i] !== digits[0]) {
      allSame = false;
      break;
    }
  }
  if (allSame) return false;
  return issuerOk(digits) && luhnValid(digits);
}

/**
 * Cards are 13–19 digits with single spaces or dashes as group separators.
 *
 * Digit/separator clusters are scanned by hand (rather than one regex) so we can:
 *   - try every 13..19-digit prefix, longest first (a card followed by an expiry "12/25"
 *     or a year column "2024" must still be found);
 *   - anchor every candidate at the FIRST digit of the cluster and only ever trim from
 *     the end — never drop leading digits, which would invent numbers inside long IDs;
 *   - keep the old strict boundary rule for clusters <= 19 digits, so a contiguous digit
 *     run is never cut in half; once the cluster is longer than 19 digits, trimming from
 *     the end is the whole point (data dumps concatenate cards with years/amounts).
 *   - refuse spans mixing ' ' and '-' (a table, not a card).
 */
function scanCards(text, out) {
  const n = text.length;

  for (let i = 0; i < n; i++) {
    if (!isDigit(text.charCodeAt(i))) continue;
    if (i > 0 && isWord(text.charCodeAt(i - 1))) continue;

    // Collect the cluster starting at i: digits joined by single ' ' / '-' separators.
    // 20 digits is enough to evaluate every 13..19-digit window; `longCluster` means the
    // real cluster continues past that (so the run is > 20 digits).
    const digitIdx = [];
    const seps = new Set();
    let p = i;
    let longCluster = false;
    while (p < n) {
      const c = text.charCodeAt(p);
      if (isDigit(c)) {
        if (digitIdx.length === 20) {
          longCluster = true;
          break;
        }
        digitIdx.push(p);
        p++;
        continue;
      }
      if ((c === 32 || c === 45) && p + 1 < n && isDigit(text.charCodeAt(p + 1))) {
        seps.add(c);
        p++;
        continue;
      }
      break;
    }
    const clusterLen = digitIdx.length;
    if (clusterLen < 13) continue;
    const allowEndTrim = longCluster || clusterLen > 19;

    // A cluster immediately followed by a letter is part of an identifier. When the
    // cluster was truncated mid-run the next code unit is a digit, which is expected.
    if (p < n) {
      const pc = text.charCodeAt(p);
      if (isUpper(pc) || isLower(pc) || pc === 95) continue;
    }

    // Longest anchored prefix wins. `allowEndTrim` exempts a cut from the "do not split
    // a contiguous digit run" rule; for short clusters the rule still applies.
    for (let len = Math.min(clusterLen, 19); len >= 13; len--) {
      const end = digitIdx[len - 1] + 1;
      if (!allowEndTrim && end < n && isDigit(text.charCodeAt(end))) continue;
      if (seps.size > 1) continue;
      let digits = '';
      for (let k = 0; k < len; k++) digits += text[digitIdx[k]];
      if (!cardIsValid(digits)) continue;
      emit(out, text, { kind: 'card', start: i, end });
      break; // longest valid window only
    }
    // Skip past the cluster; inner digits are all word-preceded and cannot start one.
    i = p - 1;
  }
}

// ---------------------------------------------------------------------------------------
// 2. IBAN — mod-97 == 1
// ---------------------------------------------------------------------------------------

const IBAN_MIN = 15; // 4 prefix + 11 BBAN
const IBAN_MAX = 34; // 4 prefix + 30 BBAN

/**
 * ISO 13616 mod-97 check. The first four characters move to the end and letters expand
 * to two decimal digits (A=10 … Z=35); the whole number must leave remainder 1.
 */
function ibanMod97(normalized) {
  const rearranged = normalized.slice(4) + normalized.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const c = rearranged.charCodeAt(i);
    if (isDigit(c)) {
      rem = (rem * 10 + (c - 48)) % 97;
    } else {
      rem = (rem * 100 + (c - 55)) % 97; // A=10 … Z=35
    }
  }
  return rem === 1;
}

/**
 * IBANs may be printed in groups of four separated by single spaces. Scanning is manual:
 * the prefix regex finds `LLNN`, then we consume alphanumerics, accepting a space only on
 * a 4-character group boundary, and try the longest valid prefix (mod-97 makes accidental
 * hits ~1/97).
 */
function scanIbans(text, out) {
  const n = text.length;

  for (let i = 0; i + 4 <= n; i++) {
    const c0 = text.charCodeAt(i);
    const c1 = text.charCodeAt(i + 1);
    if (!isUpper(c0) || !isUpper(c1)) continue;
    if (!isDigit(text.charCodeAt(i + 2)) || !isDigit(text.charCodeAt(i + 3))) continue;
    if (i > 0 && isWord(text.charCodeAt(i - 1))) continue;

    const idx = [i, i + 1, i + 2, i + 3];
    let p = i + 4;
    const scanLimit = Math.min(n, i + 4 + 40); // 34 chars + up to 8 group spaces
    while (p < scanLimit) {
      const c = text.charCodeAt(p);
      if (isUpper(c) || isDigit(c)) {
        idx.push(p);
        p++;
        continue;
      }
      if (
        c === 32 &&
        idx.length % 4 === 0 &&
        p + 1 < n &&
        (isUpper(text.charCodeAt(p + 1)) || isDigit(text.charCodeAt(p + 1)))
      ) {
        p++; // group separator, not part of the value span
        continue;
      }
      break;
    }
    if (idx.length < IBAN_MIN) {
      continue;
    }

    const maxLen = Math.min(IBAN_MAX, idx.length);
    // Same anchoring rule as cards: the candidate always starts at the first character
    // of the run. A run longer than the IBAN maximum may only be trimmed from the end
    // (dumps concatenate an IBAN with a following column); the mod-97 gate still applies.
    const allowEndTrim = idx.length > IBAN_MAX;
    let emittedEnd = -1;
    for (let len = maxLen; len >= IBAN_MIN; len--) {
      const end = idx[len - 1] + 1;
      // Cannot end in the middle of a contiguous alphanumeric run (short runs only).
      if (!allowEndTrim && len < idx.length && idx[len] === end) continue;
      let normalized = '';
      for (let k = 0; k < len; k++) normalized += text[idx[k]];
      if (!ibanMod97(normalized)) continue;
      emit(out, text, { kind: 'iban', start: i, end });
      emittedEnd = end;
      break;
    }
    // Resume after the emitted IBAN; trailing junk the look-ahead consumed (e.g. the
    // start of a second IBAN) is rescanned instead of being silently skipped.
    if (emittedEnd >= 0) i = emittedEnd - 1;
  }
}

// ---------------------------------------------------------------------------------------
// 3. US SSN — structural ranges
// ---------------------------------------------------------------------------------------

const SSN_RE = /(?<![0-9A-Za-z_])(\d{3})-(\d{2})-(\d{4})(?![0-9A-Za-z_])/g;

function ssnValid(area, group, serial) {
  if (area === '000' || area === '666') return false;
  const a = Number(area);
  if (a >= 900) return false;
  if (group === '00') return false;
  if (serial === '0000') return false;
  return true;
}

function scanSsns(text, out) {
  SSN_RE.lastIndex = 0;
  for (const m of text.matchAll(SSN_RE)) {
    if (!ssnValid(m[1], m[2], m[3])) continue;
    emit(out, text, { kind: 'ssn', start: m.index, end: m.index + m[0].length });
  }
}

// ---------------------------------------------------------------------------------------
// 4. Italian codice fiscale — odd/even positional tables, sum mod 26 -> letter
// ---------------------------------------------------------------------------------------

/** Positional values for positions 1,3,5,…,15 (digits then A–Z). */
const CF_ODD = Object.freeze([
  1, 0, 5, 7, 9, 13, 15, 17, 19, 21, // 0-9
  1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23, // A-Z
]);

/** Positional values for positions 2,4,6,…,14 (digits then A–Z). */
const CF_EVEN = Object.freeze([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, // 0-9
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, // A-Z
]);

const CF_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

/** charCode -> table index (0-9 then A-Z), or -1 when outside [0-9A-Z]. */
function cfIndex(c) {
  if (c >= 48 && c <= 57) return c - 48;
  if (c >= 65 && c <= 90) return c - 55;
  return -1;
}

/** Compute the 16th (check) letter for the first 15 characters, or null if malformed. */
function cfCheckChar(first15) {
  let sum = 0;
  for (let i = 0; i < 15; i++) {
    const ci = cfIndex(first15.charCodeAt(i));
    if (ci < 0) return null;
    sum += i % 2 === 0 ? CF_ODD[ci] : CF_EVEN[ci];
  }
  return CF_ALPHABET[sum % 26];
}

// Uppercase only: codice fiscale is printed uppercase, and restricting the charset keeps
// lowercase hex/base64 tokens from ever competing.
const CF_RE = /(?<![A-Za-z0-9_])[A-Z0-9]{15}[A-Z](?![A-Za-z0-9_])/g;

function scanCodiceFiscale(text, out) {
  CF_RE.lastIndex = 0;
  for (const m of text.matchAll(CF_RE)) {
    const code = m[0];
    const check = cfCheckChar(code.slice(0, 15));
    if (check === null || check !== code[15]) continue;
    emit(out, text, { kind: 'codice_fiscale', start: m.index, end: m.index + 16 });
  }
}

// ---------------------------------------------------------------------------------------
// orchestration
// ---------------------------------------------------------------------------------------

function normalizeKinds(kinds) {
  if (kinds === undefined || kinds === null) return new Set(KINDS);
  if (!Array.isArray(kinds)) throw new TypeError('opts.kinds must be an array of kind names');
  const set = new Set();
  for (const k of kinds) {
    if (typeof k !== 'string') throw new TypeError('opts.kinds must contain strings');
    if (KIND_PRIORITY[k]) set.add(k);
  }
  return set;
}

/**
 * Resolve overlapping findings deterministically: the longer span wins, then the
 * earlier one. The result is sorted by start and is guaranteed non-overlapping, so a
 * caller can tokenise spans left-to-right without extra conflict handling.
 *
 * Because kept spans are disjoint and start-ordered, a new finding can only ever collide
 * with the last kept span; popping it cannot expose an earlier collision.
 */
function resolveOverlaps(findings) {
  if (findings.length < 2) return findings;

  // Start-ordered sweep. Findings are emitted per kind, so this is O(n log n) and keeps
  // the result sorted by start (no second sort). Ties prefer the higher-priority kind,
  // then the longer span, then the earlier end.
  const ordered = findings.slice().sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const pa = KIND_PRIORITY[a.kind];
    const pb = KIND_PRIORITY[b.kind];
    if (pa !== pb) return pb - pa;
    const la = a.end - a.start;
    const lb = b.end - b.start;
    if (la !== lb) return lb - la;
    return a.end - b.end;
  });

  const kept = [];
  for (const f of ordered) {
    let drop = false;
    while (kept.length > 0) {
      const k = kept[kept.length - 1];
      if (f.start >= k.end) break; // no overlap
      const pf = KIND_PRIORITY[f.kind];
      const pk = KIND_PRIORITY[k.kind];
      const lf = f.end - f.start;
      const lk = k.end - k.start;
      if (pf > pk || (pf === pk && lf > lk)) {
        kept.pop(); // the new finding wins the collision
        continue;
      }
      drop = true;
      break;
    }
    if (!drop) kept.push(f);
  }
  return kept;
}

/**
 * Scan `text` for checksum-validated identifiers.
 *
 * @param {string} text
 * @param {{kinds?: string[]}} [opts]
 * @returns {Array<{label:string,start:number,end:number,value:string,kind:string,reason:string}>}
 */
export function scanChecksummed(text, opts) {
  if (typeof text !== 'string') {
    throw new TypeError('scanChecksummed(text, opts): text must be a string');
  }
  if (text.length === 0) return [];

  const options = opts ?? {};
  if (typeof options !== 'object') {
    throw new TypeError('scanChecksummed(text, opts): opts must be an object');
  }
  const wanted = normalizeKinds(options.kinds);

  const out = [];
  if (wanted.has('card')) scanCards(text, out);
  if (wanted.has('iban')) scanIbans(text, out);
  if (wanted.has('ssn')) scanSsns(text, out);
  if (wanted.has('codice_fiscale')) scanCodiceFiscale(text, out);

  const findings = resolveOverlaps(out);
  assertSpans(text, findings);
  return findings;
}
