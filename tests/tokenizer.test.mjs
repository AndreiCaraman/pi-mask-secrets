#!/usr/bin/env node
/**
 * tests/tokenizer.test.mjs — direct @huggingface/tokenizers equivalence.
 *
 * The expected values in tests/fixtures/gv-tokenizer-equivalence.json were
 * generated from the old @huggingface/transformers 4.3.1 AutoTokenizer on the
 * exact bundled gv files, before that dependency was removed. Coverage:
 *   - representative Unicode/CJK/emoji/tabs/newlines/special/long inputs
 *   - 150 deterministic random + vocab-derived corpus strings
 *   - 300 decoded token pieces
 *   - every vocabulary entry (full sorted vocab hash)
 *   - special token ids via Tokenizer.token_to_id()
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { Tokenizer } from '@huggingface/tokenizers';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const MODEL_DIR = path.join(ROOT, 'models', 'gv');
const FIXTURE = path.join(HERE, 'fixtures', 'gv-tokenizer-equivalence.json');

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
const eq = (name, actual, expected) =>
  ok(Object.is(actual, expected), name, `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
const idsHash = (ids) => sha256(ids.join(','));

const fixture = JSON.parse(fs.readFileSync(FIXTURE, 'utf8'));
const tokenizerJSONRaw = fs.readFileSync(path.join(MODEL_DIR, 'tokenizer.json'));
const tokenizerConfigRaw = fs.readFileSync(path.join(MODEL_DIR, 'tokenizer_config.json'));
const tokenizerJSON = JSON.parse(tokenizerJSONRaw.toString('utf8'));
const tokenizerConfig = JSON.parse(tokenizerConfigRaw.toString('utf8'));
const tokenizer = new Tokenizer(tokenizerJSON, tokenizerConfig);

section('bundled files');
eq('tokenizer.json sha256 matches the reference', sha256(tokenizerJSONRaw), fixture.tokenizerJsonSha256);
eq('tokenizer_config.json sha256 matches the reference', sha256(tokenizerConfigRaw), fixture.tokenizerConfigSha256);
ok(fs.existsSync(path.join(MODEL_DIR, 'onnx', 'model_quantized.onnx')), 'gv ONNX graph is bundled');

section('special tokens');
for (const [name, expected] of Object.entries(fixture.specialIds.new)) {
  const token = tokenizerConfig[name];
  eq(`${name} id via token_to_id`, tokenizer.token_to_id(token), expected);
  eq(`${name} id agrees with the old tokenizer`, expected, fixture.specialIds.old[name]);
}
eq('unknown token id', tokenizer.token_to_id('[DEFINITELY_NOT_A_TOKEN]'), undefined);

section('exact token ids');
let staticCases = 0;
for (const testCase of fixture.cases.filter((c) => c.kind === 'static')) {
  staticCases++;
  const ids = tokenizer.encode(testCase.text, { add_special_tokens: true }).ids;
  eq(`static ids ${JSON.stringify(testCase.text.slice(0, 24))}`, JSON.stringify(ids), JSON.stringify(testCase.ids));
}
ok(staticCases >= 25, `representative static cases covered (${staticCases})`);

section('broad corpus hashes');
let corpusCases = 0;
for (const testCase of fixture.cases.filter((c) => c.kind === 'corpus')) {
  corpusCases++;
  const ids = tokenizer.encode(testCase.text, { add_special_tokens: true }).ids;
  const label = `corpus ${corpusCases} (${testCase.idsLength} ids, ${testCase.text.length} chars)`;
  eq(`${label} length`, ids.length, testCase.idsLength);
  eq(`${label} hash`, idsHash(ids), testCase.idsHash);
}
ok(corpusCases >= 150, `broad corpus covered (${corpusCases})`);

section('decoded pieces');
for (const testCase of fixture.decodeCases) {
  const decoded = tokenizer.decode([testCase.id], { skip_special_tokens: false });
  eq(`decode id ${testCase.id}`, JSON.stringify(decoded), JSON.stringify(testCase.decoded));
}

section('full vocabulary');
const entries = [...tokenizer.get_vocab().entries()].sort((a, b) => a[0].localeCompare(b[0]));
eq('vocab size', entries.length, fixture.vocabSize);
eq('entire vocab token->id map hash', sha256(JSON.stringify(entries)), fixture.vocabSha256);

console.log('\n================================================');
console.log(`PASS ${passed}  FAIL ${failed}`);
if (failed) {
  console.log('failed assertions:');
  for (const failure of failures) console.log(`  - ${failure}`);
}
console.log('================================================');
process.exitCode = failed === 0 ? 0 : 1;
