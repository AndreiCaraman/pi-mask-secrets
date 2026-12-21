#!/usr/bin/env node
/**
 * tests/pii.test.mjs — src/pii.mjs is the only model-windowing authority.
 *
 * Forces a tiny token window so entities really cross window boundaries, then
 * checks complete coverage, original UTF-16 offsets and direct-tokenizer ids.
 */

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPiiEngine, labelToCategory, alignTokenPieces } from '../src/pii.mjs';
import * as policy from '../src/policy.mjs';
import { MODEL_DIR, MODEL_ONNX } from '../src/models.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
void ROOT;

let passed = 0;
let failed = 0;
const failures = [];
const section = (name) => console.log(`\n# ${name}`);
const ok = (cond, name, detail = '') => {
  if (cond) {
    passed++;
    console.log(`  ok   ${name}`);
  } else {
    failed++;
    failures.push(`${name}${detail ? ` — ${detail}` : ''}`);
    console.log(`  FAIL ${name}${detail ? ` — ${detail}` : ''}`);
  }
};
const eq = (name, actual, expected) => ok(Object.is(actual, expected), name, `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);

section('windowing authority');
ok(typeof policy.chunkText === 'undefined', 'policy.mjs no longer exports chunkText');
ok(typeof policy.CHUNK_SIZE === 'undefined', 'policy.mjs has no character chunk size');
eq('label mapping', labelToCategory('B-EMAIL_ADDRESS'), 'private_email');
eq('outside label', labelToCategory('O'), null);
eq('unknown entity maps to other_pii', labelToCategory('B-NEW_ENTITY'), 'other_pii');

const engine = await createPiiEngine({
  id: 'gv',
  dir: MODEL_DIR,
  onnxPath: MODEL_ONNX,
  window: 510,
  overlap: 48,
  threads: 8,
});
ok(engine.window === 510, 'engine uses the production token window');

const filler =
  'The quarterly report for the northern region was reviewed by the operations team on Tuesday morning. ';
const longBase = filler.repeat(600);

/** Find a character prefix of longBase whose token count is at/near target. */
function prefixNearTokens(target) {
  let lo = 0;
  let hi = longBase.length;
  let best = '';
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    let cut = mid;
    while (cut < longBase.length && longBase[cut] !== ' ') cut++;
    const candidate = longBase.slice(0, cut);
    const count = engine.encode(candidate).length;
    if (count <= target) {
      best = candidate;
      lo = cut + 1;
    } else {
      hi = mid - 1;
    }
  }
  return best;
}

// Window starts are 0, 462, 924, ... (510 - 48). Put an entity at token
// indices around 505 and 967 so it overlaps a window transition.
const boundaryTexts = [];
let base = '';
for (const [target, email] of [
  [505, 'boundary-one@example.com'],
  [967, 'boundary-two@example.com'],
]) {
  const prefix = prefixNearTokens(target);
  const text = `${prefix} ${email} ${longBase}`;
  boundaryTexts.push({ target, email, text, ids: engine.encode(text).length });
  base += text;
}
for (const item of boundaryTexts) {
  ok(item.ids > 510, `boundary fixture ${item.target} spans more than one window (${item.ids} ids)`);
  const spans = await engine.detect(item.text);
  const at = item.text.indexOf(item.email);
  const found = spans.some(
    (span) => span.label === 'private_email' && span.start < at + item.email.length && span.end > at,
  );
  ok(found, `entity around token ${item.target} is found across a window boundary`);
  ok(spans.every((span) => item.text.slice(span.start, span.end) === span.text), `boundary ${item.target}: every span honors its offsets`);
}

// Long input: no character budget, just token windows to the end.
let longText = longBase;
for (const [at, email] of [
  [longText.length - 100, 'tail.entity@example.com'],
  [Math.floor(longText.length / 2), 'middle.entity@example.com'],
  [100, 'head.entity@example.com'],
].sort((a, b) => b[0] - a[0])) {
  longText = `${longText.slice(0, at)} ${email} ${longText.slice(at)}`;
}
ok(longText.length > 40000, `long direct-engine text exceeds 40k (${longText.length})`);
const longSpans = await engine.detect(longText);
for (const email of ['head.entity@example.com', 'middle.entity@example.com', 'tail.entity@example.com']) {
  const at = longText.indexOf(email);
  ok(
    longSpans.some((span) => span.label === 'private_email' && span.start < at + email.length && span.end > at),
    `>40k direct engine finds ${email}`,
  );
}

section('adversarial alignment');
const alignProbe = alignTokenPieces('hello world', ['hello', 'definitely-not-present', 'world']);
eq('aligner reports an unlocatable emitted token', alignProbe.missing.length, 1);
eq('aligner still advances past the missing token', alignProbe.offsets[2][0], 6);
const adversarial = [
  ['NUL run', '\u0000'.repeat(300)],
  ['emoji run', '\u{1F600}'.repeat(300)],
  ['ZWJ run', '\u200d'.repeat(300)],
  ['zero-width space run', '\u200b'.repeat(300)],
  ['mixed Unicode run', '\u0000\u{1F600}\u200b\u200d'.repeat(120)],
];
for (const [name, prefix] of adversarial) {
  const text = `${prefix} mail adversarial.person@example.com now`;
  const spans = await engine.detect(text);
  const email = 'adversarial.person@example.com';
  const at = text.indexOf(email);
  const found = spans.filter((span) => span.label === 'private_email' && span.start < at + email.length && span.end > at);
  ok(found.length > 0, `${name}: email after dropped-token run is found`);
  ok(
    spans.every((span) => text.slice(span.start, span.end) === span.text),
    `${name}: every returned span still honors its original offsets`,
  );
  ok(!spans.some((span) => span.start < 0 || span.end > text.length || span.end <= span.start), `${name}: no invalid span offsets`);
}

// This deterministic tokenizer edge case emits a continuation token that cannot
// be located in normalised text. The engine must fail closed, not return [].
const unalignable =
  '\ud83d-\u00e9w\u597d\u0439\u03c7\u0000\u03bf\u007f\u00fa\u200bR\u00fc\u007fF\u0430\u200b\u06281';
const unalignableTokens = engine.encode(unalignable);
ok(unalignableTokens.length > 2, 'unalignable fixture tokenizes to content tokens');
let alignmentFailure = null;
try {
  await engine.detect(unalignable);
} catch (error) {
  alignmentFailure = error;
}
eq('incomplete alignment fails closed instead of returning empty spans', alignmentFailure?.name, 'AlignmentError');
ok(/alignment incomplete/.test(String(alignmentFailure?.message ?? '')), 'alignment failure names the incomplete coverage', String(alignmentFailure));

await engine.dispose();

console.log('\n================================================');
console.log(`PASS ${passed}  FAIL ${failed}`);
if (failed) {
  console.log('failed assertions:');
  for (const failure of failures) console.log(`  - ${failure}`);
}
console.log('================================================');
process.exitCode = failed === 0 ? 0 : 1;
