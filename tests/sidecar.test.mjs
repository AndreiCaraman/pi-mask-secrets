#!/usr/bin/env node
/** tests/sidecar.test.mjs — sidecar request/timeout/stop/no-orphan behaviour. */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createSidecarClient,
  minimalNodeEnv,
  resolveNodeExecutable,
  DEFAULT_REQUEST_TIMEOUT_MS,
  DEFAULT_READY_TIMEOUT_MS,
} from '../src/sidecar.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'privacy-gate-sidecar-'));
const SERVER = path.join(TMP, 'fake-server.mjs');
fs.writeFileSync(
  SERVER,
  `#!/usr/bin/env node
import readline from 'node:readline';
const send = (frame) => process.stdout.write(JSON.stringify(frame) + '\\n');
send({ event: 'ready', pid: process.pid });
const rl = readline.createInterface({ input: process.stdin });
let chain = Promise.resolve();
rl.on('line', (line) => {
  chain = chain.then(async () => {
    const req = JSON.parse(line);
    if (req.op === 'ping') return send({ id: req.id, ok: true, pid: process.pid, envThreads: process.env.PRIVACY_GATE_THREADS, hasHome: Object.hasOwn(process.env, 'HOME') });
    if (req.op === 'hang') return new Promise(() => {});
    if (req.op === 'crash') process.exit(42);
    if (req.op === 'shutdown') { send({ id: req.id, ok: true, bye: true }); setTimeout(() => process.exit(0), 5); return; }
    send({ id: req.id, ok: false, error: 'unknown test op' });
  });
});
rl.on('close', () => process.exit(0));
`,
  { mode: 0o644 },
);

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
const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};
const tick = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

section('environment + node resolution');
const env = minimalNodeEnv({ PATH: '/bin', HOME: '/home/private', SECRET_TOKEN: 'nope', LANG: 'C.UTF-8' }, 3);
eq('PATH is forwarded', env.PATH, '/bin');
eq('threads are forwarded', env.PRIVACY_GATE_THREADS, '3');
eq('HOME is excluded', env.HOME, undefined);
eq('credentials are excluded', env.SECRET_TOKEN, undefined);
eq('configured node path wins', resolveNodeExecutable({ PII_GATE_NODE: '/opt/node/bin/node' }), '/opt/node/bin/node');
eq('otherwise PATH node is used', resolveNodeExecutable({}), process.platform === 'win32' ? 'node.exe' : 'node');

section('start / request / idempotent stop');
const client = createSidecarClient({ scriptPath: SERVER, requestTimeoutMs: 500, readyTimeoutMs: 2000 });
const ping = await client.request('ping');
ok(ping.ok, 'ping succeeds');
eq('child sees the configured thread count', ping.envThreads, '8');
eq('child does not inherit HOME', ping.hasHome, false);
const pid = client.status().pid;
ok(pid > 0 && alive(pid), 'sidecar has a live pid');
await client.stop();
await client.stop();
ok(!alive(pid), 'idempotent stop leaves no orphan');
eq('status is stopped', client.status().running, false);

section('reload after stop');
const ping2 = await client.request('ping');
ok(ping2.ok && client.status().running, 'client starts a fresh child after stop');
const pid2 = client.status().pid;
ok(pid2 > 0 && pid2 !== pid, 'reload uses a new pid');
await client.stop();
ok(!alive(pid2), 'reloaded child is cleaned up');

section('ready-timeout retry uses a fresh child');
const flakyCount = path.join(TMP, 'flaky-count');
const flakyPids = path.join(TMP, 'flaky-pids');
const flakyServer = path.join(TMP, 'flaky-ready.mjs');
fs.writeFileSync(
  flakyServer,
  `#!/usr/bin/env node
import fs from 'node:fs';
import readline from 'node:readline';
const countFile = ${JSON.stringify(flakyCount)};
const pidFile = ${JSON.stringify(flakyPids)};
let count = 0;
try { count = Number(fs.readFileSync(countFile, 'utf8')) || 0; } catch {}
fs.writeFileSync(countFile, String(count + 1));
fs.appendFileSync(pidFile, String(process.pid) + '\\n');
if (count === 0) {
  setInterval(() => {}, 1000);
} else {
  process.stdout.write(JSON.stringify({ event: 'ready', pid: process.pid }) + '\\n');
  const rl = readline.createInterface({ input: process.stdin });
  rl.on('line', (line) => {
    const req = JSON.parse(line);
    if (req.op === 'shutdown') { process.stdout.write(JSON.stringify({ id: req.id, ok: true }) + '\\n'); setTimeout(() => process.exit(0), 5); }
    else process.stdout.write(JSON.stringify({ id: req.id, ok: true, pid: process.pid }) + '\\n');
  });
  rl.on('close', () => process.exit(0));
}
`,
);
const flaky = createSidecarClient({ scriptPath: flakyServer, requestTimeoutMs: 500, readyTimeoutMs: 150 });
let firstReadyError = null;
try {
  await flaky.request('ping');
} catch (error) {
  firstReadyError = error;
}
ok(/did not become ready/.test(String(firstReadyError?.message ?? '')), 'first ready timeout rejects', String(firstReadyError));
const retryPing = await flaky.request('ping');
ok(retryPing.ok, 'retry after ready timeout starts a fresh child');
const flakyPid = flaky.status().pid;
const flakyAllPids = fs.readFileSync(flakyPids, 'utf8').split('\n').filter(Boolean).map(Number);
ok(flakyAllPids.length >= 2, `ready timeout spawned and replaced a child (${flakyAllPids.length} launches)`);
await flaky.stop();
for (const pid of flakyAllPids) ok(!alive(pid), `ready-timeout launch ${pid} is not orphaned`);

section('stale child exit cannot reject a new generation');
const race = createSidecarClient({ scriptPath: SERVER, requestTimeoutMs: 5000, readyTimeoutMs: 2000 });
await race.request('ping');
const oldRacePid = race.status().pid;
const oldRaceChild = race.state.proc;
const oldRaceGen = race.state.generation;
// Simulate the timeout/abort detach: ownership is cleared while the old child is alive.
race.state.proc = null;
race.state.ready = false;
const newRace = await race.request('ping');
const newRacePid = race.status().pid;
ok(newRace.ok && newRacePid !== oldRacePid, 'replacement child is running');
const racePending = race.request('hang').then(
  () => ({ ok: true }),
  (error) => ({ ok: false, error }),
);
await tick(30);
oldRaceChild.kill('SIGKILL');
await tick(120);
const raceOutcome = await Promise.race([racePending.then(() => 'settled'), tick(100).then(() => 'pending')]);
eq('stale exit leaves the new request pending', raceOutcome, 'pending');
ok(race.state.generation > oldRaceGen, 'generation advanced for the replacement child');
ok(race.status().running && race.status().pid === newRacePid, 'stale exit did not unown the replacement child');
await race.stop();
const raceError = await racePending;
ok(raceError.ok === false && /stopped/.test(String(raceError.error?.message ?? '')), 'stop still rejects the new request');
ok(!alive(oldRacePid) && !alive(newRacePid), 'no orphan from the exit race');

section('timeout rejection');
const timeoutClient = createSidecarClient({ scriptPath: SERVER, requestTimeoutMs: 120, readyTimeoutMs: 2000 });
await timeoutClient.request('ping');
const timeoutPid = timeoutClient.status().pid;
let timeoutError = null;
try {
  await timeoutClient.request('hang');
} catch (error) {
  timeoutError = error;
}
ok(/did not answer/.test(String(timeoutError?.message ?? '')), 'timeout rejects with a clear reason', String(timeoutError));
await tick(100);
ok(!alive(timeoutPid), 'timed-out child is killed');
await timeoutClient.stop();

section('crash rejection + recovery');
const crashClient = createSidecarClient({ scriptPath: SERVER, requestTimeoutMs: 500, readyTimeoutMs: 2000 });
await crashClient.request('ping');
const crashPid = crashClient.status().pid;
let crashError = null;
try {
  await crashClient.request('crash');
} catch (error) {
  crashError = error;
}
ok(/exited during a request/.test(String(crashError?.message ?? '')), 'crash rejects the pending request', String(crashError));
await tick(50);
ok(!alive(crashPid), 'crashed child is gone');
const afterCrash = await crashClient.request('ping');
ok(afterCrash.ok, 'next request starts a fresh child');
await crashClient.stop();

section('stop rejects pending + startup failure');
const pendingClient = createSidecarClient({ scriptPath: SERVER, requestTimeoutMs: 5000, readyTimeoutMs: 2000 });
await pendingClient.request('ping');
const pendingPid = pendingClient.status().pid;
const pending = pendingClient.request('hang').then(
  () => ({ ok: true }),
  (error) => ({ ok: false, error }),
);
await tick(30);
await pendingClient.stop();
const pendingResult = await pending;
ok(pendingResult.ok === false && /stopped/.test(String(pendingResult.error?.message ?? '')), 'stop rejects an in-flight request');
ok(!alive(pendingPid), 'stop during pending request leaves no orphan');

let startError = null;
const bad = createSidecarClient({ scriptPath: path.join(TMP, 'missing.mjs') });
try {
  await bad.start();
} catch (error) {
  startError = error;
}
ok(/script missing/.test(String(startError?.message ?? '')), 'missing script rejects at start', String(startError));
let badSpawn = null;
const badNode = createSidecarClient({ scriptPath: SERVER, nodePath: path.join(TMP, 'no-node') });
try {
  await badNode.request('ping');
} catch (error) {
  badSpawn = error;
}
ok(/spawn failed|ENOENT/.test(String(badSpawn?.message ?? '')), 'missing node binary rejects', String(badSpawn));
await badNode.stop();

section('ready timeout + configured node path');
const noReadyScript = path.join(TMP, 'no-ready.mjs');
fs.writeFileSync(noReadyScript, 'setInterval(() => {}, 1000);\n');
const noReady = createSidecarClient({ scriptPath: noReadyScript, readyTimeoutMs: 120, requestTimeoutMs: 500 });
let readyError = null;
try {
  await noReady.start();
} catch (error) {
  readyError = error;
}
ok(/did not become ready/.test(String(readyError?.message ?? '')), 'ready timeout rejects', String(readyError));
const noReadyPid = noReady.status().pid;
await tick(80);
ok(!alive(noReadyPid), 'ready-timeout child is killed');
await noReady.stop();

const configured = createSidecarClient({ scriptPath: SERVER, nodePath: process.execPath, requestTimeoutMs: 500, readyTimeoutMs: 2000 });
const configuredPing = await configured.request('ping');
ok(configuredPing.ok, 'configured Node path starts the child');
await configured.stop();

section('malformed model output fails closed');
const badModelDir = path.join(TMP, 'bad-model');
fs.mkdirSync(badModelDir, { recursive: true });
fs.copyFileSync(path.join(ROOT, 'src', 'model-server.mjs'), path.join(badModelDir, 'model-server.mjs'));
fs.writeFileSync(
  path.join(badModelDir, 'models.mjs'),
  `export async function detectPii() { return 'not-an-array'; }\nexport async function unloadModel() { return true; }\nexport function loadedModels() { return []; }\nexport function modelInfo() { return {}; }\n`,
);
const malformed = createSidecarClient({
  scriptPath: path.join(badModelDir, 'model-server.mjs'),
  requestTimeoutMs: 1000,
  readyTimeoutMs: 2000,
});
let malformedError = null;
try {
  await malformed.request('detect', { text: 'mail a@b.co' });
} catch (error) {
  malformedError = error;
}
ok(/non-array result/.test(String(malformedError?.message ?? '')), 'model server returns an error frame for non-array detectPii output', String(malformedError));
await malformed.stop();

eq('default request timeout is 30s', DEFAULT_REQUEST_TIMEOUT_MS, 30_000);
eq('default ready timeout is 20s', DEFAULT_READY_TIMEOUT_MS, 20_000);
fs.rmSync(TMP, { recursive: true, force: true });

console.log('\n================================================');
console.log(`PASS ${passed}  FAIL ${failed}`);
if (failed) {
  console.log('failed assertions:');
  for (const failure of failures) console.log(`  - ${failure}`);
}
console.log('================================================');
process.exitCode = failed === 0 ? 0 : 1;
