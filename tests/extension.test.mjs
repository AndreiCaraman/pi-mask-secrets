#!/usr/bin/env node
/**
 * tests/extension.test.mjs — extension orchestration suite.
 *
 * Phase A uses temporary extension copies with deterministic stub detectors and
 * a fake NDJSON model sidecar, so failure, timeout and recovery paths are fast
 * and reproducible. Phase B loads the real extension (bundled gv model,
 * vendored betterleaks, real checksums) and drives the production sidecar.
 *
 * Isolated from live user state: HOME is a temp dir, and the extension reads
 * only its own <extension>/config.json and <extension>/models/gv.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'privacy-gate-ext-'));

process.env.HOME = path.join(TMP, 'home');
fs.mkdirSync(path.join(process.env.HOME, '.pi', 'agent'), { recursive: true });
delete process.env.PII_GATE_NODE;
delete process.env.PII_GATE_BETTERLEAKS;
delete process.env.PRIVACY_GATE_OBSERVER;
delete process.env.PRIVACY_GATE_OBSERVER_PORT;
delete process.env.PRIVACY_GATE_OBSERVER_TOKEN;

const PLACEHOLDER = 'privacy-gate: this request was withheld because a privacy detector failed. No conversation content was sent.';
const SECRET = 'sk_live_ABCDEFGHIJKLMN';
const PASSWORD = 'hunter2';
const CARD = 'CARD1234567890123456';
const SECRET_TEXT = `key ${SECRET} password: ${PASSWORD} weaksecret card ${CARD}`;

/* ---------------------------------------------------------------------------------------
 * assertion harness
 * --------------------------------------------------------------------------------------- */

let passed = 0;
let failed = 0;
const failures = [];
let sectionName = '(none)';
function section(name) {
  sectionName = name;
  console.log(`\n# ${name}`);
}
function ok(cond, name, detail = '') {
  if (cond) {
    passed++;
    console.log(`  ok   ${name}`);
  } else {
    failed++;
    failures.push(`${sectionName} :: ${name}${detail ? ` — ${detail}` : ''}`);
    console.log(`  FAIL ${name}${detail ? ` — ${detail}` : ''}`);
  }
  return Boolean(cond);
}
function eq(name, actual, expected) {
  return ok(Object.is(actual, expected), name, `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}
const tick = (ms = 40) => new Promise((resolve) => setTimeout(resolve, ms));

/* ---------------------------------------------------------------------------------------
 * stubs + fake sidecar
 * --------------------------------------------------------------------------------------- */

const STUB_SECRETS = String.raw`
export async function scanSecrets(text) {
  if (text.includes("SECRETS_BOOM")) throw new Error("stub secret scanner exploded");
  if (text.includes("SLOW_SECRET")) await new Promise((resolve) => setTimeout(resolve, 150));
  const out = [];
  const emit = (ruleId, category, m, value, confidence) => {
    const start = m.index + m[0].lastIndexOf(value);
    out.push({ ruleId, category, start, end: start + value.length, value, confidence });
  };
  for (const m of text.matchAll(/sk_live_[A-Za-z0-9]{10,}/g)) emit("stripe-key", "SECRET", m, m[0], "high");
  for (const m of text.matchAll(/password: (\S+)/g)) emit("generic-password", "SECRET", m, m[1], "medium");
  for (const m of text.matchAll(/weaksecret/g)) emit("weak-hint", "SECRET", m, m[0], "low");
  return out.sort((a, b) => a.start - b.start || a.end - b.end);
}
`;

const STUB_CHECKSUMS = String.raw`
export function scanChecksummed(text) {
  if (text.includes("CHECKSUMS_BOOM")) throw new Error("stub checksum detector exploded");
  const out = [];
  for (const m of text.matchAll(/CARD(\d{16})/g)) {
    const start = m.index + 4;
    out.push({ label: "account_number", kind: "card", reason: "luhn", start, end: start + m[1].length, value: m[1] });
  }
  return out.sort((a, b) => a.start - b.start || a.end - b.end);
}
`;

function fakeSidecarSource(mode) {
  return `#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const mode = ${JSON.stringify(mode)};
const callsFile = path.join(root, 'detect-calls.log');
const pidFile = path.join(root, 'sidecar-pid.log');
const threadsFile = path.join(root, 'threads.log');
const counterFile = path.join(root, 'fail-once-counter');
const send = (frame) => process.stdout.write(JSON.stringify(frame) + '\\n');
const record = (value) => fs.appendFileSync(callsFile, value + '\\n');

if (!fs.existsSync(callsFile)) fs.writeFileSync(callsFile, '');

function spansFor(text) {
  const out = [];
  const emit = (label, m, value, score) => {
    const start = m.index + m[0].lastIndexOf(value);
    out.push({ label, start, end: start + value.length, text: value, score });
  };
  for (const m of text.matchAll(/[\\w.+-]+@[\\w-]+\\.[\\w.]+/g)) emit('private_email', m, m[0], 0.97);
  for (const m of text.matchAll(/María González/g)) emit('private_person', m, m[0], 0.91);
  for (const m of text.matchAll(/\\bBob\\b/g)) emit('private_person', m, m[0], 0.3);
  return out.sort((a, b) => a.start - b.start);
}

send({ event: 'ready', pid: process.pid });
fs.writeFileSync(pidFile, String(process.pid));
fs.writeFileSync(threadsFile, String(process.env.PRIVACY_GATE_THREADS));
const rl = readline.createInterface({ input: process.stdin });
let chain = Promise.resolve();
rl.on('line', (line) => {
  chain = chain.then(async () => {
    let req;
    try { req = JSON.parse(line); } catch { send({ id: null, ok: false, error: 'invalid json' }); return; }
    try {
      if (req.op === 'ping') return send({ id: req.id, ok: true, pid: process.pid, loaded: [] });
      if (req.op === 'warm') return send({ id: req.id, ok: true, firstMs: 1, rssMB: 10, loaded: ['gv'] });
      if (req.op === 'unload') return send({ id: req.id, ok: true, unloaded: true, loaded: [] });
      if (req.op === 'shutdown') { send({ id: req.id, ok: true, bye: true }); setTimeout(() => process.exit(0), 5); return; }
      if (req.op === 'detect') {
        const text = String(req.text ?? '');
        record(text.length);
        if (mode === 'error') throw new Error('stub model exploded');
        if (mode === 'hang') return new Promise(() => {});
        if (mode === 'crash') process.exit(42);
        if (mode === 'invalid') return send({ id: req.id, ok: true, spans: 'not-an-array', ms: 1 });
        if (mode === 'fail-once') {
          let count = 0;
          try { count = Number(fs.readFileSync(counterFile, 'utf8')) || 0; } catch {}
          fs.writeFileSync(counterFile, String(count + 1));
          if (count === 0) throw new Error('transient model failure');
        }
        return send({ id: req.id, ok: true, spans: spansFor(text), ms: 1, rssMB: 10 });
      }
      send({ id: req.id, ok: false, error: 'unknown op' });
    } catch (error) {
      send({ id: req.id, ok: false, error: String(error && error.message || error), stack: String(error && error.stack || '').slice(0, 300) });
    }
  });
});
rl.on('close', () => process.exit(0));
`;
}

function makeExtensionDir(name, options = {}) {
  const dir = path.join(TMP, name);
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.copyFileSync(path.join(ROOT, 'index.ts'), path.join(dir, 'index.ts'));
  fs.copyFileSync(path.join(ROOT, 'src', 'policy.mjs'), path.join(dir, 'src', 'policy.mjs'));
  fs.copyFileSync(path.join(ROOT, 'src', 'map.mjs'), path.join(dir, 'src', 'map.mjs'));
  fs.copyFileSync(path.join(ROOT, 'src', 'observer.mjs'), path.join(dir, 'src', 'observer.mjs'));
  let sidecar = fs.readFileSync(path.join(ROOT, 'src', 'sidecar.mjs'), 'utf8');
  if (options.shortSidecarTimeout) {
    sidecar = sidecar.replace('DEFAULT_REQUEST_TIMEOUT_MS = 30_000', 'DEFAULT_REQUEST_TIMEOUT_MS = 200');
  }
  fs.writeFileSync(path.join(dir, 'src', 'sidecar.mjs'), sidecar);
  fs.writeFileSync(path.join(dir, 'src', 'model-server.mjs'), fakeSidecarSource(options.modelMode ?? 'ok'));
  if (options.secrets !== false) fs.writeFileSync(path.join(dir, 'src', 'secrets.mjs'), STUB_SECRETS);
  if (options.checksums !== false) fs.writeFileSync(path.join(dir, 'src', 'checksums.mjs'), STUB_CHECKSUMS);
  if (options.config !== null) {
    const config = options.config ?? { enabled: false, ortThreads: 8 };
    fs.writeFileSync(path.join(dir, 'config.json'), typeof config === 'string' ? config : JSON.stringify(config, null, 2));
  }
  return dir;
}

async function loadExtension(dir, { injectRequire = true } = {}) {
  const entry = path.join(dir, 'index.ts');
  if (injectRequire) globalThis.require = createRequire(entry);
  else delete globalThis.require;
  const mod = await import(pathToFileURL(entry).href);
  const hooks = new Map();
  const commands = new Map();
  await mod.default({
    on(event, handler) {
      if (!hooks.has(event)) hooks.set(event, []);
      hooks.get(event).push(handler);
    },
    registerCommand(name, def) {
      commands.set(name, def);
    },
  });
  const makeCtx = (sessionId = 'sess-test', branch = []) => {
    const notes = [];
    const statuses = [];
    return {
      notes,
      statuses,
      lastStatus: () => statuses[statuses.length - 1],
      lastNote: () => notes[notes.length - 1]?.message ?? '',
      ui: {
        notify: (message, type) => notes.push({ message, type }),
        setStatus: (key, text) => statuses.push(text),
      },
      hasUI: true,
      cwd: TMP,
      mode: 'tui',
      sessionManager: { getSessionId: () => sessionId, getBranch: () => branch },
    };
  };
  async function emit(event, payload, ctx) {
    const handlers = hooks.get(event) ?? [];
    if (event === 'context') {
      let current = { messages: payload.messages };
      for (const handler of handlers) {
        const out = await handler({ type: 'context', messages: current.messages }, ctx);
        if (out && Array.isArray(out.messages)) current = { messages: out.messages };
      }
      return current.messages;
    }
    if (event === 'message_end') {
      let current = payload.message;
      for (const handler of handlers) {
        const out = await handler({ type: 'message_end', message: current }, ctx);
        if (out && out.message) current = out.message;
      }
      return current;
    }
    if (event === 'tool_call') {
      for (const handler of handlers) {
        const out = await handler({ type: 'tool_call', ...payload }, ctx);
        if (out) return out;
      }
      return undefined;
    }
    const outs = [];
    for (const handler of handlers) outs.push(await handler({ type: event, ...payload }, ctx));
    return outs;
  }
  return { dir, hooks, commands, makeCtx, emit, mod };
}

const messageOf = (messages) => messages[0].content[0].text;
const detectLengths = (dir) => {
  const file = path.join(dir, 'detect-calls.log');
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(Number);
};
const sidecarPid = (dir) => {
  const file = path.join(dir, 'sidecar-pid.log');
  return fs.existsSync(file) ? Number(fs.readFileSync(file, 'utf8')) : 0;
};
const processAlive = (pid) => {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};
const textOf = (value) => JSON.stringify(value);

/* =======================================================================================
 * A0. shape / lifecycle / local paths
 * ======================================================================================= */

section('A0 factory + lifecycle');
const dirCore = makeExtensionDir('core');
const core = await loadExtension(dirCore);
ok(typeof core.mod.default === 'function', 'index.ts default-exports an extension factory');
for (const hook of ['session_start', 'session_shutdown', 'context', 'message_end', 'tool_call']) {
  ok(core.hooks.has(hook), `registers ${hook}`);
}
eq('registers exactly one command: pii', [...core.commands.keys()].join(','), 'pii');
const coreCtx = core.makeCtx('sess-core');
await core.emit('session_start', {}, coreCtx);
eq('session_start leaves the footer clear', coreCtx.lastStatus(), undefined);
eq('config lives in the extension root', path.dirname(core.dir), TMP);
ok(fs.existsSync(path.join(core.dir, 'config.json')), 'extension-root config.json exists');
ok(!fs.existsSync(path.join(TMP, 'home', '.pi', 'agent', 'privacy-gate')), 'no live external audit/config directory is created');
ok(!coreCtx.notes.some((note) => /audit|salt/.test(note.message)), 'startup mentions no audit/salt state');

section('A0 missing loader fails closed instead of using cwd');
const dirNoRoot = makeExtensionDir('no-root');
const noRoot = await loadExtension(dirNoRoot, { injectRequire: false });
const noRootCtx = noRoot.makeCtx('sess-no-root');
await noRoot.emit('session_start', {}, noRootCtx);
ok(noRootCtx.notes.some((note) => note.type === 'error' && /extension root|cwd fallback/.test(note.message)), 'missing loader is reported clearly', noRootCtx.lastNote());
eq('missing loader degrades the footer', noRootCtx.lastStatus(), '⚠️ privacy-gate degraded');
const noRootText = `private ${SECRET}`;
const noRootOut = await noRoot.emit(
  'context',
  { messages: [{ role: 'user', content: [{ type: 'text', text: noRootText }] }] },
  noRootCtx,
);
eq('missing loader withholds the whole context', noRootOut[0].content[0].text, PLACEHOLDER);
ok(!textOf(noRootOut).includes(SECRET), 'missing loader does not send private text');
globalThis.require = createRequire(path.join(dirCore, 'index.ts'));

/* =======================================================================================
 * A1. always-on deterministic masking (pii off)
 * ======================================================================================= */

section('A1 deterministic masking with pii off');
const userMsg = { role: 'user', content: [{ type: 'text', text: SECRET_TEXT }], timestamp: 1 };
const ctx1 = core.makeCtx('sess-core', [{ type: 'message', message: userMsg }]);
const out1 = await core.emit('context', { messages: [userMsg] }, ctx1);
const masked1 = messageOf(out1);
ok(masked1.includes('[SECRET_1]') && !masked1.includes(SECRET), 'high-confidence secret masked');
ok(masked1.includes('[SECRET_2]') && !masked1.includes(PASSWORD), 'medium-confidence password masked');
ok(masked1.includes('weaksecret'), 'low-confidence secret is never masked');
ok(masked1.includes('[ACCOUNT_NUMBER_1]') && !masked1.includes(CARD), 'checksum card masked while pii is off');
eq('original text untouched', userMsg.content[0].text, SECRET_TEXT);
ok(out1[0] !== userMsg && out1[0].content[0] !== userMsg.content[0], 'returned message/blocks are clones');
eq('non-text fields preserved', out1[0].timestamp, 1);
eq('no model process was spawned while pii is off', detectLengths(core.dir).length, 0);
eq('pii off leaves the footer clear', ctx1.lastStatus(), undefined);

const roleCases = await core.emit(
  'context',
  {
    messages: [
      { role: 'assistant', content: [{ type: 'text', text: `reply ${SECRET}` }] },
      { role: 'system', content: [{ type: 'text', text: `system ${SECRET}` }] },
      { role: 'custom', content: [{ type: 'text', text: `custom ${SECRET}` }] },
    ],
  },
  core.makeCtx('sess-core', []),
);
ok(roleCases[0].content[0].text.includes('[SECRET_'), 'assistant text is masked');
eq('system text is excluded by documented scope', roleCases[1].content[0].text, `system ${SECRET}`);
eq('custom text is excluded by documented scope', roleCases[2].content[0].text, `custom ${SECRET}`);

const nonText = {
  role: 'user',
  content: [
    { type: 'image', url: 'local://private-image' },
    { type: 'text', text: `key ${SECRET}` },
  ],
  metadata: { secretField: SECRET },
};
const nonTextOut = (await core.emit('context', { messages: [nonText] }, core.makeCtx('sess-core', [])))[0];
eq('non-text block is untouched', JSON.stringify(nonTextOut.content[0]), JSON.stringify(nonText.content[0]));
ok(nonTextOut.content[1].text.includes('[SECRET_'), 'text block beside an image is masked');
eq('non-text payload fields are not outbound-masked', nonTextOut.metadata.secretField, SECRET);

/* =======================================================================================
 * A2. byte-exact restore
 * ======================================================================================= */

section('A2 assistant restore');
const assistant = {
  role: 'assistant',
  content: [{ type: 'text', text: masked1 }],
  usage: { input: 10, output: 2 },
  timestamp: 2,
};
const restored = await core.emit('message_end', { message: assistant }, coreCtx);
eq('restore keeps the role', restored.role, 'assistant');
eq('restore is byte-exact', restored.content[0].text, SECRET_TEXT);
eq('restore preserves other fields', JSON.stringify(restored.usage), JSON.stringify(assistant.usage));
ok(assistant.content[0].text.includes('[SECRET_'), 'restore does not mutate its input');
const stringRestored = await core.emit('message_end', { message: { role: 'assistant', content: 'key [SECRET_1]' } }, coreCtx);
eq('string assistant content restores byte-exactly', stringRestored.content, `key ${SECRET}`);
const nonAssistant = await core.emit('message_end', { message: { role: 'user', content: '[SECRET_1]' } }, coreCtx);
eq('non-assistant restore is a no-op', nonAssistant.content, '[SECRET_1]');

/* =======================================================================================
 * A3. tool_call restoration + unresolved blocking
 * ======================================================================================= */

section('A3 tool_call');
const knownInput = {
  path: 'notes.txt',
  content: masked1,
  edits: [{ oldText: '[SECRET_1]', newText: '[ACCOUNT_NUMBER_1]' }],
  nested: { deep: ['[SECRET_2]'] },
};
const knownEvent = { toolCallId: 'w-known', toolName: 'write', input: knownInput };
const knownGate = await core.emit('tool_call', knownEvent, core.makeCtx('sess-core'));
eq('known tokens are allowed', knownGate, undefined);
eq('known token in content restored to plaintext', knownInput.content, SECRET_TEXT);
eq('known token in nested array restored', knownInput.nested.deep[0], PASSWORD);
eq('known token inside edit object restored', knownInput.edits[0].oldText, SECRET);
eq('known card token restored inside edit object', knownInput.edits[0].newText, CARD.replace('CARD', ''));
ok(!fs.existsSync(path.join(core.dir, 'unused')), 'no write-side artifact in the test harness');

const bashInput = { command: `echo [SECRET_1] [ACCOUNT_NUMBER_1]` };
eq('shell input with known tokens is allowed', await core.emit('tool_call', { toolCallId: 'b-known', toolName: 'bash', input: bashInput }, core.makeCtx('sess-core')), undefined);
eq('shell input strings are restored before local execution', bashInput.command, `echo ${SECRET} ${CARD.replace('CARD', '')}`);

const readInput = { path: '[SECRET_1]' };
const readEvent = { toolCallId: 'r-known', toolName: 'read', input: readInput };
eq('read with a known token is allowed', await core.emit('tool_call', readEvent, core.makeCtx('sess-core')), undefined);
eq('known token is restored for read too', readInput.path, SECRET);

for (const [tool, input] of [
  ['write', { path: 'x.txt', content: '[PERSON_99]' }],
  ['edit', { path: 'x.txt', oldText: 'a', newText: 'b [EMAIL_42]' }],
  ['write', { path: 'x.txt', edits: [{ text: '[ACCOUNT_NUMBER_42]' }] }],
  ['bash', { command: 'echo [PERSON_99]' }],
  ['powershell', { command: 'Write-Output [PERSON_99]' }],
  ['pwsh', { command: 'Write-Output [PERSON_99]' }],
]) {
  const blocked = await core.emit('tool_call', { toolCallId: `u-${tool}-${Math.random()}`, toolName: tool, input }, core.makeCtx('sess-core'));
  eq(`${tool} blocks unresolved placeholders`, blocked?.block, true);
  eq(`${tool} block reason`, blocked?.reason, 'unresolved privacy token would be written or executed locally');
}
for (const [tool, input] of [
  ['read', { path: '[PERSON_99]' }],
  ['grep', { pattern: '[PERSON_99]' }],
]) {
  const out = await core.emit('tool_call', { toolCallId: `non-${tool}`, toolName: tool, input }, core.makeCtx('sess-core'));
  eq(`non-action tool ${tool} is not blocked`, out, undefined);
  eq(`unresolved token remains in ${tool} input`, input.path ?? input.pattern, '[PERSON_99]');
}

/* =======================================================================================
 * A4. gv model masking, failure, timeout, recovery
 * ======================================================================================= */

section('A4 model masking + cache');
const dirModel = makeExtensionDir('model');
const model = await loadExtension(dirModel);
const modelCtx = model.makeCtx('sess-model');
await model.emit('session_start', {}, modelCtx);
await model.commands.get('pii').handler('on', modelCtx);
ok(/pii armed · gv · sidecar/.test(modelCtx.lastNote()), 'pii on arms gv and reports the sidecar', modelCtx.lastNote());
eq('arm leaves the footer clear', modelCtx.lastStatus(), undefined);

const modelText = `María González <a@b.co> card ${CARD} key ${SECRET} username: alice Bob`;
const modelMsg = { role: 'toolResult', toolCallId: 'call-1', toolName: 'read', content: [{ type: 'text', text: modelText }] };
const modelMasked = messageOf(await model.emit('context', { messages: [modelMsg] }, model.makeCtx('sess-model', [])));
ok(!modelMasked.includes('María González') && /\[PERSON_1\]/.test(modelMasked), 'model person masked');
ok(modelMasked.includes('[EMAIL_1]') && !modelMasked.includes('a@b.co'), 'model email masked');
ok(modelMasked.includes('Bob'), 'below-threshold model span is not masked');
ok(modelMasked.includes('username: alice'), 'username heuristic is gone; the literal text remains');
ok(modelMasked.includes('[ACCOUNT_NUMBER_1]') && !modelMasked.includes(CARD), 'checksum card masked while armed');
ok(modelMasked.includes('[SECRET_1]') && !modelMasked.includes(SECRET), 'betterleaks still masks while armed');
eq('one whole-text model request (no outer chunking)', detectLengths(dirModel).length, 1);
eq('model received the complete text length', detectLengths(dirModel)[0], modelText.length);
await model.emit('context', { messages: [modelMsg] }, model.makeCtx('sess-model', []));
eq('complete masked text is cached', detectLengths(dirModel).length, 1);

const assistantMasked = messageOf(
  await model.emit('context', { messages: [{ role: 'assistant', content: [{ type: 'text', text: 'mail a@b.co' }] }] }, model.makeCtx('sess-model', [])),
);
eq('assistant text is re-masked', assistantMasked, 'mail [EMAIL_1]');

// Old skipModelOnPaths is gone: a .log source must still be model-scanned.
await model.emit('tool_call', { toolCallId: 'log-read', toolName: 'read', input: { path: '/var/log/system.log' } }, modelCtx);
const logMasked = messageOf(
  await model.emit(
    'context',
    { messages: [{ role: 'toolResult', toolCallId: 'log-read', toolName: 'read', content: [{ type: 'text', text: 'mail log.person@example.com' }] }] },
    model.makeCtx('sess-model', []),
  ),
);
ok(logMasked.includes('[EMAIL_') && !logMasked.includes('log.person@example.com'), '*.log tool results are still model-scanned (no path skip)');

await model.commands.get('pii').handler('', modelCtx);
const modelStatus = modelCtx.lastNote();
ok(/pii: armed · gv/.test(modelStatus), 'status shows armed gv');
ok(/sidecar: running · pid \d+/.test(modelStatus), 'status shows essential sidecar health');
ok(/checksums: always on/.test(modelStatus) && /secrets: always on/.test(modelStatus), 'status shows deterministic detector health');
const armedPid = sidecarPid(dirModel);
ok(processAlive(armedPid), 'model sidecar is alive while armed');

await model.commands.get('pii').handler('off', modelCtx);
await tick(80);
ok(!processAlive(armedPid), 'pii off reaps the sidecar');
eq('pii off restores a clear footer', modelCtx.lastStatus(), undefined);
const offMasked = messageOf(
  await model.emit('context', { messages: [{ role: 'user', content: [{ type: 'text', text: `key ${SECRET} mail a@b.co` }] }] }, model.makeCtx('sess-model', [])),
);
eq('deterministic scanners still run after pii off', offMasked, 'key [SECRET_1] mail a@b.co');
await model.emit('session_shutdown', {}, modelCtx);
await model.emit('session_shutdown', {}, modelCtx);
ok(true, 'session_shutdown is idempotent');

section('A4 armed snapshot survives /pii off during an in-flight scan');
const dirArmedRace = makeExtensionDir('model-armed-race');
const armedRace = await loadExtension(dirArmedRace);
const armedRaceCtx = armedRace.makeCtx('sess-armed-race');
await armedRace.emit('session_start', {}, armedRaceCtx);
await armedRace.commands.get('pii').handler('on', armedRaceCtx);
const raceText = `SLOW_SECRET mail race.person@example.com key ${SECRET}`;
const raceMsg = { role: 'user', content: [{ type: 'text', text: raceText }] };
const inFlight = armedRace.emit('context', { messages: [raceMsg] }, armedRaceCtx);
await tick(40);
await armedRace.commands.get('pii').handler('off', armedRaceCtx);
const inFlightMasked = messageOf(await inFlight);
ok(inFlightMasked.includes('[EMAIL_') && !inFlightMasked.includes('race.person@example.com'), 'in-flight armed request keeps its model snapshot');
ok(inFlightMasked.includes('[SECRET_') && !inFlightMasked.includes(SECRET), 'in-flight armed request still masks secrets');
const callsAfterInFlight = detectLengths(dirArmedRace).length;
ok(callsAfterInFlight >= 1, 'the in-flight request actually ran the model');
const racePid = sidecarPid(dirArmedRace);
await tick(100);
ok(!processAlive(racePid), 'pii off during the scan leaves no sidecar orphan');

await armedRace.commands.get('pii').handler('on', armedRaceCtx);
const afterOffOn = messageOf(await armedRace.emit('context', { messages: [raceMsg] }, armedRace.makeCtx('sess-armed-race', [])));
ok(afterOffOn.includes('[EMAIL_') && !afterOffOn.includes('race.person@example.com'), 'pii on rescans instead of reusing deterministic-only text');
ok(detectLengths(dirArmedRace).length > callsAfterInFlight, 'pii on issued a fresh model request');
await armedRace.commands.get('pii').handler('off', armedRaceCtx);

section('A4 shutdown reaps an armed sidecar');
const dirShutdown = makeExtensionDir('model-shutdown');
const shutdownExt = await loadExtension(dirShutdown);
const shutdownCtx = shutdownExt.makeCtx('sess-shutdown');
await shutdownExt.emit('session_start', {}, shutdownCtx);
await shutdownExt.commands.get('pii').handler('on', shutdownCtx);
const shutdownPid = sidecarPid(dirShutdown);
ok(processAlive(shutdownPid), 'armed sidecar is alive before shutdown');
await shutdownExt.emit('session_shutdown', {}, shutdownCtx);
await shutdownExt.emit('session_shutdown', {}, shutdownCtx);
await tick(80);
ok(!processAlive(shutdownPid), 'idempotent session_shutdown reaps the armed sidecar');

section('A4 model failure is fail-closed');
const dirFail = makeExtensionDir('model-fail', { modelMode: 'error' });
const fail = await loadExtension(dirFail);
const failCtx = fail.makeCtx('sess-fail');
await fail.emit('session_start', {}, failCtx);
await fail.commands.get('pii').handler('on', failCtx);
const failedOut = await fail.emit(
  'context',
  { messages: [{ role: 'user', content: [{ type: 'text', text: `private ${SECRET} a@b.co ${CARD}` }] }] },
  failCtx,
);
eq('model failure returns exactly one placeholder message', failedOut.length, 1);
eq('placeholder text is harmless', failedOut[0].content[0].text, PLACEHOLDER);
const failedJson = textOf(failedOut);
for (const forbidden of [SECRET, 'a@b.co', CARD, 'private']) ok(!failedJson.includes(forbidden), `placeholder contains no ${forbidden}`);
ok(failCtx.notes.some((note) => note.type === 'error' && /pii model failed|request withheld/.test(note.message)), 'model failure is notified clearly');
eq('model failure degrades the footer', failCtx.lastStatus(), '⚠️ privacy-gate degraded');
await fail.emit('context', { messages: [{ role: 'user', content: [{ type: 'text', text: `private ${SECRET} a@b.co ${CARD}` }] }] }, failCtx);
eq('failed text is never cached; it scans again', detectLengths(dirFail).length, 2);
await fail.commands.get('pii').handler('', failCtx);
ok(/pii: armed · gv · DEGRADED/.test(failCtx.lastNote()), '/pii shows armed-but-degraded model health');
await fail.commands.get('pii').handler('off', failCtx);
const afterFailOff = messageOf(
  await fail.emit('context', { messages: [{ role: 'user', content: [{ type: 'text', text: `key ${SECRET} mail a@b.co ${CARD}` }] }] }, failCtx),
);
eq('pii off after failure restores deterministic masking', afterFailOff, 'key [SECRET_1] mail a@b.co CARD[ACCOUNT_NUMBER_1]');
eq('footer recovers after pii off', failCtx.lastStatus(), undefined);

section('A4 malformed model output is fail-closed');
const dirMalformed = makeExtensionDir('model-malformed', { modelMode: 'invalid' });
const malformedExt = await loadExtension(dirMalformed);
const malformedCtx = malformedExt.makeCtx('sess-malformed');
await malformedExt.emit('session_start', {}, malformedCtx);
await malformedExt.commands.get('pii').handler('on', malformedCtx);
const malformedOut = await malformedExt.emit(
  'context',
  { messages: [{ role: 'user', content: [{ type: 'text', text: `key ${SECRET} mail a@b.co` }] }] },
  malformedCtx,
);
eq('non-array model output returns the placeholder', malformedOut[0].content[0].text, PLACEHOLDER);
ok(malformedCtx.notes.some((note) => note.type === 'error' && /model sidecar returned no span list/.test(note.message)), 'malformed model output is notified', malformedCtx.lastNote());
eq('malformed model output degrades the footer', malformedCtx.lastStatus(), '⚠️ privacy-gate degraded');
await malformedExt.commands.get('pii').handler('off', malformedCtx);

section('A4 transient model failure recovers afresh');
const dirRecover = makeExtensionDir('model-recover', { modelMode: 'fail-once' });
const recover = await loadExtension(dirRecover);
const recoverCtx = recover.makeCtx('sess-recover');
await recover.emit('session_start', {}, recoverCtx);
await recover.commands.get('pii').handler('on', recoverCtx);
const recoverMsg = { role: 'user', content: [{ type: 'text', text: `mail a@b.co key ${SECRET}` }] };
const firstTry = await recover.emit('context', { messages: [recoverMsg] }, recoverCtx);
eq('first request is withheld', firstTry[0].content[0].text, PLACEHOLDER);
const secondTry = messageOf(await recover.emit('context', { messages: [recoverMsg] }, recoverCtx));
eq('second request rescans and succeeds', secondTry, 'mail [EMAIL_1] key [SECRET_1]');
eq('recovery made two model calls (failed result was not cached)', detectLengths(dirRecover).length, 2);
eq('footer clears after recovery', recoverCtx.lastStatus(), undefined);
await recover.commands.get('pii').handler('off', recoverCtx);

section('A4 model timeout is fail-closed');
const dirTimeout = makeExtensionDir('model-timeout', { modelMode: 'hang', shortSidecarTimeout: true });
const timeout = await loadExtension(dirTimeout);
const timeoutCtx = timeout.makeCtx('sess-timeout');
await timeout.emit('session_start', {}, timeoutCtx);
await timeout.commands.get('pii').handler('on', timeoutCtx);
const timeoutOut = await timeout.emit(
  'context',
  { messages: [{ role: 'user', content: [{ type: 'text', text: `key ${SECRET} mail a@b.co` }] }] },
  timeoutCtx,
);
eq('timeout returns the placeholder', timeoutOut[0].content[0].text, PLACEHOLDER);
ok(timeoutCtx.notes.some((note) => /did not answer|pii model failed/.test(note.message)), 'timeout is notified', timeoutCtx.lastNote());
const timeoutPid = sidecarPid(dirTimeout);
await tick(100);
ok(!processAlive(timeoutPid), 'timed-out sidecar is killed, no orphan');
await timeout.commands.get('pii').handler('off', timeoutCtx);

section('A4 deterministic detector failures are fail-closed');
for (const [name, options, marker] of [
  ['secrets', {}, 'SECRETS_BOOM'],
  ['checksums', {}, 'CHECKSUMS_BOOM'],
  ['missing-secrets', { secrets: false }, ''],
]) {
  const dir = makeExtensionDir(`fail-${name}`, options);
  const ext = await loadExtension(dir);
  const ctx = ext.makeCtx(`sess-${name}`);
  await ext.emit('session_start', {}, ctx);
  const text = `${marker} key ${SECRET} a@b.co ${CARD}`;
  const out = await ext.emit('context', { messages: [{ role: 'user', content: [{ type: 'text', text }] }] }, ctx);
  eq(`${name} failure returns a placeholder`, out[0].content[0].text, PLACEHOLDER);
  ok(!textOf(out).includes(SECRET) && !textOf(out).includes('a@b.co'), `${name} failure leaks no private text`);
  eq(`${name} failure degrades the footer`, ctx.lastStatus(), '⚠️ privacy-gate degraded');
  await ext.commands.get('pii').handler('', ctx);
  ok(/DEGRADED/.test(ctx.lastNote()), `${name} failure is visible in /pii`);
}

/* =======================================================================================
 * A5. commands + config
 * ======================================================================================= */

section('A5 commands');
const cmdCtx = core.makeCtx('sess-core');
await core.commands.get('pii').handler('', cmdCtx);
const status = cmdCtx.lastNote();
for (const expected of ['privacy-gate v', 'secrets: always on', 'checksums: always on', 'pii: off', 'deterministic scanners stay enabled', 'config: ', 'sidecar: not running']) {
  ok(status.includes(expected), `status includes ${expected}`, status);
}
eq('completions list only on/off', core.commands.get('pii').getArgumentCompletions('').map((c) => c.value).join(','), 'on,off');
await core.commands.get('pii').handler('on gv', cmdCtx);
ok(/usage \/pii \[on\|off\]/.test(cmdCtx.lastNote()), 'extra args are rejected with usage');
for (const sub of ['model', 'compare', 'report', 'diagnose']) {
  await core.commands.get('pii').handler(sub, cmdCtx);
  ok(/unknown subcommand/.test(cmdCtx.lastNote()), `/pii ${sub} no longer exists`);
}
await core.commands.get('pii').handler('off', cmdCtx);
ok(/already off/.test(cmdCtx.lastNote()), '/pii off is idempotent while already off');

section('A5 config');
const dirDefaults = makeExtensionDir('cfg-defaults', { config: null });
const defaults = await loadExtension(dirDefaults);
const defaultsCtx = defaults.makeCtx('sess-defaults');
await defaults.emit('session_start', {}, defaultsCtx);
await defaults.commands.get('pii').handler('', defaultsCtx);
ok(/config: .*\(defaults\)/.test(defaultsCtx.lastNote()), 'missing config shows defaults', defaultsCtx.lastNote());
ok(/threads 8/.test(defaultsCtx.lastNote()), 'default threads are 8');
ok(/pii: off/.test(defaultsCtx.lastNote()), 'default enabled=false leaves pii off');

const dirCfg = makeExtensionDir('cfg-full', {
  modelMode: 'ok',
  config: {
    '//': 'unknown settings from the old schema are ignored',
    enabled: true,
    ortThreads: 3,
    activeModel: 'hl',
    modelBackend: 'inprocess',
    piiBudgetChars: 1,
    usernamesAlwaysOn: false,
    skipModelOnPaths: ['*.log'],
  },
});
const cfg = await loadExtension(dirCfg);
const cfgCtx = cfg.makeCtx('sess-cfg');
await cfg.emit('session_start', {}, cfgCtx);
ok(cfgCtx.notes.some((note) => /pii armed from config\.json \(gv\)/.test(note.message)), 'enabled:true auto-arms gv');
const cfgMasked = messageOf(
  await cfg.emit('context', { messages: [{ role: 'user', content: [{ type: 'text', text: `username: alice a@b.co ${CARD}` }] }] }, cfg.makeCtx('sess-cfg', [])),
);
ok(cfgMasked.includes('username: alice'), 'removed usernamesAlwaysOn setting has no effect');
ok(cfgMasked.includes('[EMAIL_1]'), 'model runs with auto-arm');
ok(cfgMasked.includes('[ACCOUNT_NUMBER_1]'), 'checksums run with auto-arm');
await tick(30);
ok(fs.readFileSync(path.join(dirCfg, 'sidecar-pid.log'), 'utf8').length > 0, 'auto-arm starts the sidecar lazily on the first covered request');
eq('config ortThreads reaches the child environment', fs.readFileSync(path.join(dirCfg, 'threads.log'), 'utf8'), '3');
const childEnv = await (async () => {
  await cfg.commands.get('pii').handler('off', cfgCtx);
  return true;
})();
ok(childEnv, 'auto-armed session can be disarmed');

const dirBroken = makeExtensionDir('cfg-broken', { config: '{ not json' });
const broken = await loadExtension(dirBroken);
const brokenCtx = broken.makeCtx('sess-broken');
await broken.emit('session_start', {}, brokenCtx);
ok(brokenCtx.notes.some((note) => /not valid JSON/.test(note.message)), 'broken config warns instead of throwing');
eq('broken config falls back to a clear footer', brokenCtx.lastStatus(), undefined);

// A config edit is picked up by /pii without restarting the session.
fs.writeFileSync(path.join(core.dir, 'config.json'), JSON.stringify({ enabled: false, ortThreads: 5 }));
await core.commands.get('pii').handler('', cmdCtx);
ok(/threads 5/.test(cmdCtx.lastNote()), '/pii re-reads extension config');

/* =======================================================================================
 * B. real integration (bundled gv model + vendored betterleaks + real checksums)
 * ======================================================================================= */

section('B real integration');
delete process.env.PII_GATE_NODE;
delete process.env.PII_GATE_BETTERLEAKS;
delete process.env.PRIVACY_GATE_OBSERVER;
delete process.env.PRIVACY_GATE_OBSERVER_PORT;
delete process.env.PRIVACY_GATE_OBSERVER_TOKEN;
const realEntry = path.join(ROOT, 'index.ts');
globalThis.require = createRequire(realEntry);
const realMod = await import(pathToFileURL(realEntry).href);
const realHooks = new Map();
const realCommands = new Map();
await realMod.default({
  on(event, handler) {
    if (!realHooks.has(event)) realHooks.set(event, []);
    realHooks.get(event).push(handler);
  },
  registerCommand(name, def) {
    realCommands.set(name, def);
  },
});
const realNotes = [];
const realStatuses = [];
const realCtx = {
  notes: realNotes,
  statuses: realStatuses,
  lastStatus: () => realStatuses[realStatuses.length - 1],
  lastNote: () => realNotes[realNotes.length - 1]?.message ?? '',
  ui: { notify: (message, type) => realNotes.push({ message, type }), setStatus: (key, text) => realStatuses.push(text) },
  sessionManager: { getSessionId: () => 'sess-real', getBranch: () => [] },
};
const realEmit = async (event, payload) => {
  if (event === 'context') return (await realHooks.get('context')[0]({ type: 'context', ...payload }, realCtx)).messages;
  if (event === 'message_end') return (await realHooks.get('message_end')[0]({ type: 'message_end', ...payload }, realCtx)).message;
  return undefined;
};
await realHooks.get('session_start')[0]({}, realCtx);
eq('real extension starts healthy', realCtx.lastStatus(), undefined);

function luhnValid(value) {
  let sum = 0;
  for (let i = 0; i < value.length; i++) {
    let d = value.charCodeAt(value.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}
function makeCard(prefix15) {
  for (let d = 0; d <= 9; d++) if (luhnValid(`${prefix15}${d}`)) return `${prefix15}${d}`;
  throw new Error('no card check digit');
}
function makeIban(country, bban) {
  const numeric = (value) => [...value].map((ch) => (/[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch)).join('');
  const rearranged = `${bban}${country}00`;
  const remainder = Number(BigInt(numeric(rearranged)) % 97n);
  return `${country}${String(98 - remainder).padStart(2, '0')}${bban}`;
}
const realCard = makeCard('401218529630741');
const realIban = makeIban('DE', '370400440532013000');
const realSsn = '078-05-1120';
const realCf = 'RSSMRA85T10A562S';
const realSecret = 's3cr3tpass';
const realText = `Deploy postgres://user:${realSecret}@host:5432/app card ${realCard} iban ${realIban} ssn ${realSsn} cf ${realCf} username: real_user_1 mail maria.gonzalez@example.com`;
const realMsg = { role: 'user', content: [{ type: 'text', text: realText }], timestamp: 1 };
const realMasked = messageOf(await realEmit('context', { messages: [realMsg] }));
ok(!realMasked.includes(realSecret) && realMasked.includes('[SECRET_'), 'real betterleaks masks the credential URI', realMasked);
ok(!realMasked.includes(realCard) && realMasked.includes('[ACCOUNT_NUMBER_'), 'real checksums mask the Luhn card');
ok(!realMasked.includes(realIban), 'real checksums mask the IBAN');
ok(!realMasked.includes(realSsn), 'real checksums mask the SSN');
ok(!realMasked.includes(realCf), 'real checksums mask the codice fiscale');
ok(realMasked.includes('username: real_user_1'), 'real checksums no longer run the username heuristic');
ok(realMasked.includes('maria.gonzalez@example.com'), 'email stays untouched while pii is off');
eq('real masking leaves the original alone', realMsg.content[0].text, realText);
const realRestored = await realEmit('message_end', { message: { role: 'assistant', content: [{ type: 'text', text: realMasked }] } });
eq('real mask -> restore is byte-exact', realRestored.content[0].text, realText);

const integrity = await import(pathToFileURL(path.join(ROOT, 'src', 'models.mjs')).href);
const verified = integrity.verifyModelIntegrity();
eq('bundled gv files pass the integrity manifest', verified.files, 5);
ok(integrity.MODEL_DIR.startsWith(ROOT) && integrity.MODEL_DIR.includes(path.join('models', 'gv')), 'model path is extension-local');
ok(!integrity.MODEL_DIR.includes('.pi/agent/privacy-gate'), 'model path does not use the live external directory');

await realCommands.get('pii').handler('on', realCtx);
const armNote = realCtx.lastNote();
ok(/pii armed · gv · sidecar/.test(armNote), 'real /pii on gv arms the sidecar', armNote);
ok(/pid \d+/.test(armNote), 'real arm reports the child pid', armNote);
const realModelText = 'write to maria.gonzalez@example.com please';
const realModelMasked = messageOf(await realEmit('context', { messages: [{ role: 'user', content: [{ type: 'text', text: realModelText }] }] }));
ok(realModelMasked.includes('[EMAIL_') && !realModelMasked.includes('maria.gonzalez@example.com'), 'real gv masks the email', realModelMasked);

// Dropped-token runs used to strand the aligner and silently lose all later PII.
const adversarialText = `${'\u0000'.repeat(300)}${'\u{1F600}'.repeat(300)}${'\u200d'.repeat(300)} mail align.real@example.com tail`;
const adversarialMasked = messageOf(await realEmit('context', { messages: [{ role: 'user', content: [{ type: 'text', text: adversarialText }] }] }));
ok(adversarialMasked.includes('[EMAIL_') && !adversarialMasked.includes('align.real@example.com'), 'real gv+aligner finds email after long NUL/emoji/zero-width runs');
const adversarialAgain = messageOf(await realEmit('context', { messages: [{ role: 'user', content: [{ type: 'text', text: adversarialText }] }] }));
eq('adversarial masked result is complete and cacheable', adversarialAgain, adversarialMasked);

// Longer than the old 40k character budget: the whole text must be scanned,
// including entities near the old cutoff.
const filler = 'Quarterly report reviewed by the operations team. ';
let longText = filler.repeat(1000);
for (const [position, email] of [
  [48000, 'boundary-four@example.com'],
  [41200, 'boundary-three@example.com'],
  [39800, 'boundary-two@example.com'],
  [8000, 'boundary-one@example.com'],
].sort((a, b) => b[0] - a[0])) {
  longText = `${longText.slice(0, position)} ${email} ${longText.slice(position)}`;
}
ok(longText.length > 40000, `long fixture exceeds the old 40k budget (${longText.length} chars)`);
const longMasked = messageOf(await realEmit('context', { messages: [{ role: 'user', content: [{ type: 'text', text: longText }] }] }));
for (const email of ['boundary-one@example.com', 'boundary-two@example.com', 'boundary-three@example.com', 'boundary-four@example.com']) {
  ok(!longMasked.includes(email), `>40k text: ${email} was model-scanned`);
}
ok((longMasked.match(/\[EMAIL_/g) ?? []).length >= 4, 'all boundary emails were masked');

// Alignment failures must reach the host as detector failures, never as a
// successful empty span list that would then be cached.
const unalignableReal =
  '\ud83d-\u00e9w\u597d\u0439\u03c7\u0000\u03bf\u007f\u00fa\u200bR\u00fc\u007fF\u0430\u200b\u06281';
const unalignableMsg = { role: 'user', content: [{ type: 'text', text: `key ${realSecret} ${unalignableReal}` }] };
const unalignableOut = await realEmit('context', { messages: [unalignableMsg] });
eq('real alignment failure returns the whole-context placeholder', unalignableOut[0].content[0].text, PLACEHOLDER);
ok(!textOf(unalignableOut).includes(realSecret), 'real alignment failure leaks no secret text');
ok(realNotes.some((note) => /alignment incomplete/.test(note.message)), 'real alignment failure is notified', realCtx.lastNote());
const unalignableAgain = await realEmit('context', { messages: [unalignableMsg] });
eq('alignment failure is not cached as a successful empty result', unalignableAgain[0].content[0].text, PLACEHOLDER);

await realCommands.get('pii').handler('', realCtx);
const realStatus = realCtx.lastNote();
const realPidMatch = realStatus.match(/pid (\d+)/);
const realPid = realPidMatch ? Number(realPidMatch[1]) : 0;
ok(realPid > 0 && processAlive(realPid), 'real sidecar pid is alive');
await realCommands.get('pii').handler('off', realCtx);
await tick(100);
ok(!processAlive(realPid), 'real /pii off leaves no sidecar orphan');
eq('real /pii off restores a clear footer', realCtx.lastStatus(), undefined);
await realHooks.get('session_shutdown')[0]({}, realCtx);
await realHooks.get('session_shutdown')[0]({}, realCtx);
ok(true, 'real session_shutdown is idempotent');
ok(!fs.existsSync(path.join(TMP, 'home', '.pi', 'agent', 'privacy-gate')), 'real integration created no live external state');

/* ---------------------------------------------------------------------------------------
 * cleanup + summary
 * --------------------------------------------------------------------------------------- */

delete globalThis.require;
try {
  fs.rmSync(TMP, { recursive: true, force: true });
} catch {
  /* ignore */
}

console.log('\n================================================');
console.log(`PASS ${passed}  FAIL ${failed}`);
if (failed) {
  console.log('failed assertions:');
  for (const failure of failures) console.log(`  - ${failure}`);
}
console.log('================================================');
process.exitCode = failed === 0 ? 0 : 1;
