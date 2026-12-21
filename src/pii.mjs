/**
 * pii.mjs — ONNX token-classification engine with direct tokenizer access.
 *
 * This module is the single authority for model windowing. Callers pass the
 * whole text once; the engine tokenises it, maps decoded pieces back onto
 * UTF-16 offsets in the original string, and runs overlapping token windows
 * (gv: 510 tokens, 48-token overlap) until the complete input has been covered.
 *
 * Dependencies: @huggingface/tokenizers (tokenizer.json + tokenizer_config.json)
 * and onnxruntime-node (Tensor / InferenceSession). No remote model access.
 */

import fs from 'node:fs';
import path from 'node:path';
import { Tokenizer } from '@huggingface/tokenizers';
import * as ort from 'onnxruntime-node';

const LABEL_CATEGORY = new Map([
  ['PERSON', 'private_person'],
  ['NAME', 'private_person'],
  ['FIRST_NAME', 'private_person'],
  ['LAST_NAME', 'private_person'],
  ['EMAIL', 'private_email'],
  ['EMAIL_ADDRESS', 'private_email'],
  ['PHONE', 'private_phone'],
  ['PHONE_NUMBER', 'private_phone'],
  ['FAX', 'private_phone'],
  ['ADDRESS', 'private_address'],
  ['STREET_ADDRESS', 'private_address'],
  ['LOCATION', 'private_address'],
  ['POSTCODE', 'private_address'],
  ['ZIP_CODE', 'private_address'],
  ['CITY', 'private_address'],
  ['COUNTRY', 'private_address'],
  ['ACCOUNT_ID', 'account_number'],
  ['ACCOUNT_NUMBER', 'account_number'],
  ['BANK_ACCOUNT', 'account_number'],
  ['CREDIT_CARD', 'account_number'],
  ['CREDIT_CARD_CVV', 'account_number'],
  ['IBAN_CODE', 'account_number'],
  ['IBAN', 'account_number'],
  ['FINANCIAL', 'account_number'],
  ['US_BANK_NUMBER', 'account_number'],
  ['US_SSN', 'account_number'],
  ['US_ITIN', 'account_number'],
  ['SSN', 'account_number'],
  ['TAX_ID', 'account_number'],
  ['NATIONAL_ID', 'account_number'],
  ['MEDICAL_ID', 'account_number'],
  ['PASSPORT', 'account_number'],
  ['US_PASSPORT', 'account_number'],
  ['DRIVER_LICENSE', 'account_number'],
  ['US_DRIVER_LICENSE', 'account_number'],
  ['LICENSE_NUMBER', 'account_number'],
  ['PASSWORD', 'secret'],
  ['SECRET', 'secret'],
  ['API_KEY', 'secret'],
  ['URL', 'private_url'],
  ['DATE', 'private_date'],
  ['DATE_TIME', 'private_date'],
  ['DATE_OF_BIRTH', 'private_date'],
]);

export function labelToCategory(modelLabel) {
  if (!modelLabel) return null;
  const raw = String(modelLabel).toUpperCase().trim();
  if (raw === 'O') return null;
  const type = raw.replace(/^[BIES]-/, '');
  return LABEL_CATEGORY.get(type) ?? 'other_pii';
}

const r1 = (n) => +n.toFixed(1);

// ---- normalisation shared by token-text and document-text -------------------
function makeNormalizer(text) {
  const chars = [];
  const map = [];
  let oi = 0;
  for (const cp of text) {
    const origLen = cp.length;
    const n = cp.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
    for (let k = 0; k < n.length; k++) {
      chars.push(n[k]);
      map.push(oi);
    }
    oi += origLen;
  }
  map.push(oi);
  return { norm: chars.join(''), map };
}

const normStr = (s) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();

export class AlignmentError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'AlignmentError';
    this.details = details;
  }
}

/**
 * Align decoded token pieces onto the original text.
 *
 * The tokenizer drops some content entirely (NULs, zero-width joiners) and emits
 * a single [UNK] for long emoji runs, so a bounded lookahead is unsafe: it can
 * strand the cursor before real text and silently lose every later entity. The
 * aligner therefore uses a bounded fast path and an unbounded fallback. Every
 * emitted non-special token must align; otherwise `missing` is non-empty and the
 * engine fails closed instead of returning a partial span list.
 */
export function alignTokenPieces(text, pieces) {
  const { norm, map } = makeNormalizer(text);
  const offsets = new Array(pieces.length);
  let npos = 0;
  let aligned = 0;
  let total = 0;
  const missing = [];
  const LOOKAHEAD = 256;
  for (let i = 0; i < pieces.length; i++) {
    const raw = pieces[i];
    if (raw === null) {
      const o = map[Math.min(npos, map.length - 1)];
      offsets[i] = [o, o];
      continue;
    }
    const needle = normStr(raw).replace(/^\s+/, '');
    if (!needle) {
      const o = map[Math.min(npos, map.length - 1)];
      offsets[i] = [o, o];
      continue;
    }
    total++;
    while (npos < norm.length && /\s/.test(norm[npos]) && norm[npos] !== needle[0]) npos++;
    let a = -1;
    if (norm.startsWith(needle, npos)) a = npos;
    else {
      const hi = Math.min(norm.length, npos + LOOKAHEAD + needle.length);
      const cand = norm.slice(npos, hi).indexOf(needle);
      if (cand >= 0) a = npos + cand;
      else a = norm.indexOf(needle, npos); // skip dropped-token runs without losing later text
    }
    if (a === -1) {
      missing.push({ index: i, piece: String(raw).slice(0, 60) });
      const o = map[Math.min(npos, map.length - 1)];
      offsets[i] = [o, o];
      continue;
    }
    npos = a + needle.length;
    offsets[i] = [map[a], map[Math.min(npos, map.length - 1)]];
    aligned++;
  }
  return { offsets, aligned, total, missing };
}

// ---- BIO -> spans ----------------------------------------------------------
function decodeBio(offsets, labels, scores, skip) {
  const ents = [];
  let cur = null;
  const flush = () => {
    if (cur) {
      ents.push(cur);
      cur = null;
    }
  };
  for (let i = 0; i < labels.length; i++) {
    if (skip[i]) {
      flush();
      continue;
    }
    const lab = labels[i];
    const off = offsets[i];
    if (!lab || lab === 'O' || !off) {
      flush();
      continue;
    }
    const dash = lab.indexOf('-');
    if (dash < 0) {
      flush();
      continue;
    }
    const pre = lab.slice(0, dash);
    const type = lab.slice(dash + 1);
    if (pre === 'B') {
      flush();
      cur = { type, start: off[0], end: off[1], score: scores[i] };
    } else if (cur && cur.type === type) {
      cur.end = off[1];
      cur.score = Math.min(cur.score, scores[i]);
    } else {
      flush();
      cur = { type, start: off[0], end: off[1], score: scores[i] };
    }
  }
  flush();
  return ents.filter((e) => e.end > e.start);
}

function tokenContent(value) {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && typeof value.content === 'string') return value.content;
  return null;
}

function loadTokenizer(dir) {
  const tokenizerJSON = JSON.parse(fs.readFileSync(path.join(dir, 'tokenizer.json'), 'utf8'));
  const tokenizerConfig = JSON.parse(fs.readFileSync(path.join(dir, 'tokenizer_config.json'), 'utf8'));
  const tokenizer = new Tokenizer(tokenizerJSON, tokenizerConfig);

  const specialTokens = new Set();
  for (const key of ['cls_token', 'sep_token', 'bos_token', 'eos_token', 'pad_token', 'unk_token', 'mask_token']) {
    const token = tokenContent(tokenizerConfig[key]);
    if (token) specialTokens.add(token);
  }
  const additional = tokenizerConfig.additional_special_tokens;
  if (Array.isArray(additional)) {
    for (const value of additional) {
      const token = tokenContent(value);
      if (token) specialTokens.add(token);
    }
  }
  for (const added of tokenizerJSON.added_tokens ?? []) {
    if (added?.special && typeof added.content === 'string') specialTokens.add(added.content);
  }
  const specialIds = new Set();
  for (const token of specialTokens) {
    const id = tokenizer.token_to_id(token);
    if (Number.isInteger(id)) specialIds.add(id);
  }
  return { tokenizer, specialIds };
}

/**
 * Create (but do not cache) a PII engine bound to one model directory.
 * Callers own the lifecycle: call `dispose()` to release the ORT session.
 */
export async function createPiiEngine({ id = 'gv', dir, onnxPath, window = 510, overlap = 48, threads = 8 } = {}) {
  if (!dir || !onnxPath) throw new TypeError('createPiiEngine requires { dir, onnxPath }');
  if (!fs.existsSync(onnxPath)) throw new Error(`ONNX model not found: ${onnxPath}`);
  if (!fs.existsSync(path.join(dir, 'tokenizer.json'))) throw new Error(`tokenizer.json not found in ${dir}`);
  if (!fs.existsSync(path.join(dir, 'tokenizer_config.json'))) throw new Error(`tokenizer_config.json not found in ${dir}`);

  const t0 = performance.now();
  const cfg = JSON.parse(fs.readFileSync(path.join(dir, 'config.json'), 'utf8'));
  const id2label = cfg.id2label;
  if (!id2label) throw new Error(`config.json in ${dir} has no id2label map`);
  const nLabels = Object.keys(id2label).length;

  const { tokenizer, specialIds } = loadTokenizer(dir);

  const session = await ort.InferenceSession.create(onnxPath, {
    executionProviders: ['cpu'],
    graphOptimizationLevel: 'all',
    intraOpNumThreads: Math.max(1, Number(threads) || 8),
    interOpNumThreads: 1,
    executionMode: 'sequential',
  });
  const loadMs = r1(performance.now() - t0);

  const decodeCache = new Map();
  function pieceOf(tokId) {
    if (specialIds.has(tokId)) return null;
    let value = decodeCache.get(tokId);
    if (value === undefined) {
      let decoded = tokenizer.decode([tokId], { skip_special_tokens: false });
      if (decoded.startsWith('##')) decoded = decoded.slice(2);
      decodeCache.set(tokId, decoded);
      value = decoded;
    }
    return value;
  }

  function encode(text) {
    return tokenizer.encode(text, { add_special_tokens: true }).ids.map(Number);
  }

  async function forward(ids) {
    const feeds = {
      input_ids: new ort.Tensor('int64', BigInt64Array.from(ids.map(BigInt)), [1, ids.length]),
      attention_mask: new ort.Tensor('int64', BigInt64Array.from(ids.map(() => 1n)), [1, ids.length]),
    };
    const out = await session.run(feeds);
    const logits = out.logits ?? Object.values(out)[0];
    const [, seq, nl] = logits.dims;
    const data = logits.data;
    const labels = new Array(seq);
    const scores = new Array(seq);
    for (let t = 0; t < seq; t++) {
      const base = t * nl;
      let best = -Infinity;
      let bi = 0;
      for (let l = 0; l < nl; l++) {
        const v = data[base + l];
        if (v > best) {
          best = v;
          bi = l;
        }
      }
      labels[t] = id2label[bi];
      let max = -Infinity;
      for (let l = 0; l < nl; l++) if (data[base + l] > max) max = data[base + l];
      let sum = 0;
      for (let l = 0; l < nl; l++) sum += Math.exp(data[base + l] - max);
      scores[t] = 1 / sum;
    }
    return { labels, scores };
  }

  async function runWindow(text, ids, offsets, skip) {
    const { labels, scores } = await forward(ids);
    const ents = decodeBio(offsets, labels, scores, skip);
    return ents.map((e) => {
      if (!Number.isInteger(e.start) || !Number.isInteger(e.end) || e.start < 0 || e.end > text.length || e.end <= e.start) {
        throw new AlignmentError('model span falls outside aligned text', { start: e.start, end: e.end, chars: text.length });
      }
      return {
        label: labelToCategory(e.type) ?? 'other_pii',
        start: e.start,
        end: e.end,
        text: text.slice(e.start, e.end),
        score: e.score,
      };
    });
  }

  /**
   * Detect PII in the whole text. Overlapping token windows cover the complete
   * input; there is no character cap or outer chunking layer.
   */
  async function detect(text) {
    if (typeof text !== 'string' || text.length === 0) return [];
    const allIds = encode(text);
    if (allIds.length === 0) return [];
    const pieces = allIds.map(pieceOf);
    const alignment = alignTokenPieces(text, pieces);
    if (alignment.missing.length > 0) {
      throw new AlignmentError(
        `tokenizer alignment incomplete: ${alignment.missing.length}/${alignment.total} emitted tokens could not be located`,
        { missing: alignment.missing.slice(0, 5), chars: text.length },
      );
    }
    const { offsets } = alignment;
    const skip = allIds.map((tid) => specialIds.has(tid));

    if (allIds.length <= window + 2) {
      return (await runWindow(text, allIds, offsets, skip)).sort((a, b) => a.start - b.start || a.end - b.end);
    }

    const step = Math.max(1, window - overlap);
    const seen = new Map();
    for (let s = 0; s < allIds.length; s += step) {
      const e = Math.min(s + window, allIds.length);
      const winIds = allIds.slice(s, e);
      const winSkip = skip.slice(s, e);
      const winOffs = offsets.slice(s, e);
      for (const en of await runWindow(text, winIds, winOffs, winSkip)) {
        const key = `${en.label}:${en.start}:${en.end}`;
        const prev = seen.get(key);
        if (!prev || en.score > prev.score) seen.set(key, en);
      }
      if (e >= allIds.length) break;
    }
    return [...seen.values()].sort((a, b) => a.start - b.start || a.end - b.end);
  }

  async function dispose() {
    try {
      if (typeof session.release === 'function') await session.release();
    } catch {
      /* already released */
    }
  }

  return { id, dir, onnxPath, loadMs, window, nLabels, detect, encode, dispose };
}
