#!/usr/bin/env node
/**
 * tests/secrets.test.mjs — betterleaks wrapper: offsets, async behaviour, timeout,
 * bounded concurrency and missing-binary failure. No network.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { scanSecrets, BetterleaksError, HARD_TIMEOUT_MS, MAX_CONCURRENT, sanitizeText } from '../src/secrets.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'privacy-gate-secrets-'));
const BIN = path.join(ROOT, 'vendor', 'betterleaks');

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

const prevBin = process.env.PRIVACY_GATE_BETTERLEAKS;
const restoreBin = () => {
  if (prevBin === undefined) delete process.env.PRIVACY_GATE_BETTERLEAKS;
  else process.env.PRIVACY_GATE_BETTERLEAKS = prevBin;
};

async function fakeBin(name, body) {
  const file = path.join(TMP, name);
  fs.writeFileSync(file, body, { mode: 0o755 });
  return file;
}

section('vendored binary integrity');
const manifest = fs.readFileSync(path.join(ROOT, 'vendor', 'CHECKSUMS.txt'), 'utf8');
const declared = manifest.match(/^#?\s*([0-9a-f]{64})\s+betterleaks\b/m)?.[1];
eq('vendor/CHECKSUMS.txt declares the binary sha256', declared, createHash('sha256').update(fs.readFileSync(BIN)).digest('hex'));

section('offsets and confidence');
const credential = 's3cr3tpass';
const text = `héllo 🔑\r\npostgres://user:${credential}@host:5432/app\r\nfooter`;
process.env.PRIVACY_GATE_BETTERLEAKS = BIN;
const findings = await scanSecrets(text);
const found = findings.find((f) => f.value === credential);
ok(Boolean(found), 'postgres credential is found');
if (found) {
  eq('start is a UTF-16 offset after CRLF + emoji', found.start, text.indexOf(credential));
  eq('end is exact', found.end, text.indexOf(credential) + credential.length);
  eq('slice(start,end) === value', text.slice(found.start, found.end), credential);
  eq('category', found.category, 'SECRET');
  eq('confidence is normalized', found.confidence, 'medium');
  eq('rule id preserved', found.ruleId, 'generic-credential-uri');
}
const password = await scanSecrets('password = "hunter2"');
eq('low-confidence password is reported (caller decides masking)', password[0]?.confidence, 'low');
eq('password value is narrowed to the secret', password[0]?.value, 'hunter2');
eq('empty input returns []', (await scanSecrets('')).length, 0);
eq('whitespace input returns []', (await scanSecrets(' \n\t ')).length, 0);
let typeError = null;
try {
  await scanSecrets(42);
} catch (error) {
  typeError = error;
}
ok(typeError instanceof TypeError, 'non-string input throws TypeError');
eq('sanitizeText replaces a lone surrogate', sanitizeText('a\uD800b'), 'a\uFFFDb');
eq('lone surrogate does not shift offsets', (await scanSecrets(`a\uD800b postgres://u:${credential}@h/x`)).find((f) => f.value === credential)?.start, `a\uD800b postgres://u:`.length);

section('empty input does not spawn');
const marker = path.join(TMP, 'spawn-marker');
const markerBin = await fakeBin('marker-bin', `#!/bin/sh\ntouch "${marker}"\nprintf '[]'\n`);
process.env.PRIVACY_GATE_BETTERLEAKS = markerBin;
await scanSecrets('');
await scanSecrets('   \n\t');
ok(!fs.existsSync(marker), 'empty/whitespace input never starts betterleaks');
restoreBin();

section('timeout');
const slow = await fakeBin('slow-bin', '#!/bin/sh\nexec sleep 5\n');
process.env.PRIVACY_GATE_BETTERLEAKS = slow;
const t0 = performance.now();
let timeoutError = null;
try {
  await scanSecrets('password = "hunter2"', { timeoutMs: 150 });
} catch (error) {
  timeoutError = error;
}
const elapsed = performance.now() - t0;
ok(timeoutError instanceof BetterleaksError, 'timeout throws BetterleaksError');
eq('timeout detail is marked', timeoutError?.details?.timedOut, true);
eq('timeout signal is SIGKILL', timeoutError?.details?.signal, 'SIGKILL');
ok(elapsed < 2000, `timeout returns promptly (${Math.round(elapsed)} ms)`);

section('missing binary fails closed');
process.env.PRIVACY_GATE_BETTERLEAKS = path.join(TMP, 'does-not-exist');
let missingError = null;
try {
  await scanSecrets('password = "hunter2"');
} catch (error) {
  missingError = error;
}
ok(missingError instanceof BetterleaksError, 'missing binary throws BetterleaksError');

section('async: no event-loop block');
const slowAsync = await fakeBin('slow-async', '#!/bin/sh\nsleep 0.4\nprintf \'[]\'\n');
process.env.PRIVACY_GATE_BETTERLEAKS = slowAsync;
const scanPromise = scanSecrets('anything');
const race = await Promise.race([
  new Promise((resolve) => setTimeout(() => resolve('timer'), 50)),
  scanPromise.then(() => 'scan'),
]);
eq('a concurrent timer wins while betterleaks runs', race, 'timer');
await scanPromise;

section('bounded process concurrency');
const lockDir = path.join(TMP, 'lock');
const counter = path.join(TMP, 'active');
const peaks = path.join(TMP, 'peaks');
const concurrent = await fakeBin(
  'concurrent-bin',
  `#!/bin/sh
while ! mkdir "${lockDir}" 2>/dev/null; do sleep 0.01; done
cur=$(cat "${counter}" 2>/dev/null || echo 0)
cur=$((cur + 1))
echo "$cur" > "${counter}"
echo "$cur" >> "${peaks}"
rmdir "${lockDir}"
sleep 0.12
while ! mkdir "${lockDir}" 2>/dev/null; do sleep 0.01; done
cur=$(cat "${counter}" 2>/dev/null || echo 0)
echo $((cur - 1)) > "${counter}"
rmdir "${lockDir}"
printf '[]'
`,
);
process.env.PRIVACY_GATE_BETTERLEAKS = concurrent;
await Promise.all(Array.from({ length: 6 }, () => scanSecrets('parallel probe')));
const observed = fs.readFileSync(peaks, 'utf8').split('\n').filter(Boolean).map(Number);
const maxObserved = Math.max(...observed);
ok(maxObserved <= MAX_CONCURRENT, `never exceeds MAX_CONCURRENT=${MAX_CONCURRENT} betterleaks processes (peak ${maxObserved})`);
ok(maxObserved >= 2, `concurrency is actually exercised (peak ${maxObserved})`);

eq('advertised hard timeout remains 5000 ms', HARD_TIMEOUT_MS, 5000);
restoreBin();
fs.rmSync(TMP, { recursive: true, force: true });

console.log('\n================================================');
console.log(`PASS ${passed}  FAIL ${failed}`);
if (failed) {
  console.log('failed assertions:');
  for (const failure of failures) console.log(`  - ${failure}`);
}
console.log('================================================');
process.exitCode = failed === 0 ? 0 : 1;
