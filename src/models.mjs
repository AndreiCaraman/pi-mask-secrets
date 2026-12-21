/**
 * models.mjs — gv model catalogue and lifecycle (no pi dependency).
 *
 * The complete gv bundle lives in <extension>/models/gv and is verified against
 * models/gv/CHECKSUMS.txt before the ONNX session is created. There is no
 * download, no Hugging Face access, no spike import and no provisioning step.
 */

import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createPiiEngine } from './pii.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

const MODEL_ID = 'gv';
const MODEL = Object.freeze({
  id: MODEL_ID,
  label: 'gravitee-io/bert-small-pii-detection',
  window: 510,
  overlap: 48,
});

export const MODEL_DIR = path.resolve(HERE, '..', 'models', MODEL_ID);
export const MODEL_ONNX = path.join(MODEL_DIR, 'onnx', 'model_quantized.onnx');
const REQUIRED_MODEL_FILES = Object.freeze([
  'config.json',
  'tokenizer.json',
  'tokenizer_config.json',
  'special_tokens_map.json',
  'onnx/model_quantized.onnx',
]);

const DEFAULT_THREADS = 8;

export class ModelIntegrityError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'ModelIntegrityError';
    this.details = details;
  }
}

const exists = (file) => {
  try {
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
};

/** Parse `sha256sum`-style lines. */
function readChecksums(dir = MODEL_DIR) {
  const file = path.join(dir, 'CHECKSUMS.txt');
  const text = fs.readFileSync(file, 'utf8');
  const entries = new Map();
  for (const line of text.split(/\r?\n/)) {
    const match = line.trim().match(/^([0-9a-f]{64})\s+\*?(.+)$/i);
    if (match) entries.set(match[2], match[1].toLowerCase());
  }
  return entries;
}

/** Verify every required model file against the bundled manifest. */
export function verifyModelIntegrity(dir = MODEL_DIR) {
  const manifestFile = path.join(dir, 'CHECKSUMS.txt');
  if (!exists(manifestFile)) throw new ModelIntegrityError(`model checksum manifest missing: ${manifestFile}`);
  let entries;
  try {
    entries = readChecksums(dir);
  } catch (error) {
    throw new ModelIntegrityError(`could not read model checksums: ${error.message}`, { dir });
  }
  for (const rel of REQUIRED_MODEL_FILES) {
    const file = path.join(dir, rel);
    if (!exists(file)) throw new ModelIntegrityError(`required model file missing: ${file}`, { dir, file: rel });
    const expected = entries.get(rel);
    if (!expected) throw new ModelIntegrityError(`no checksum recorded for ${rel}`, { dir, file: rel });
    const actual = createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    if (actual !== expected) {
      throw new ModelIntegrityError(`checksum mismatch for ${rel}`, { dir, file: rel, expected, actual });
    }
  }
  return { dir, files: REQUIRED_MODEL_FILES.length };
}

const threads = () => {
  const n = Number(process.env.PRIVACY_GATE_THREADS);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : DEFAULT_THREADS;
};

let engine = null;
let lifecycle = Promise.resolve();
function exclusive(fn) {
  const run = lifecycle.then(fn, fn);
  lifecycle = run.then(
    () => {},
    () => {},
  );
  return run;
}

async function releaseEngine() {
  if (!engine) return false;
  const current = engine;
  engine = null;
  await current.dispose();
  return true;
}

async function loadEngine() {
  if (engine) return engine;
  verifyModelIntegrity(MODEL_DIR);
  engine = await createPiiEngine({
    id: MODEL_ID,
    dir: MODEL_DIR,
    onnxPath: MODEL_ONNX,
    window: MODEL.window,
    overlap: MODEL.overlap,
    threads: threads(),
  });
  return engine;
}

/**
 * Run gv PII detection over the complete text. Long inputs are token-windowed
 * inside src/pii.mjs; callers must not chunk by character count.
 *
 * @param {string} text
 * @returns {Promise<Array<{label:string,start:number,end:number,text:string,score:number}>>}
 */
export async function detectPii(text) {
  if (typeof text !== 'string') throw new TypeError('detectPii(text): text must be a string');
  if (text.length === 0 || text.trim().length === 0) return [];
  return exclusive(async () => {
    const current = await loadEngine();
    return current.detect(text);
  });
}

/** Free the ORT session; the next detectPii() verifies and reloads lazily. */
export async function unloadModel() {
  return exclusive(releaseEngine);
}

/** @returns {string[]} resident model ids (empty or ['gv']) */
export function loadedModels() {
  return engine ? [MODEL_ID] : [];
}

export function modelInfo() {
  return {
    id: MODEL_ID,
    dir: MODEL_DIR,
    onnxPath: MODEL_ONNX,
    window: MODEL.window,
    overlap: MODEL.overlap,
    loaded: Boolean(engine),
    threads: threads(),
  };
}

export default detectPii;
