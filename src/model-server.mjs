#!/usr/bin/env node
/**
 * model-server.mjs — long-lived gv ONNX sidecar for the privacy gate.
 *
 * Why a child: the compiled pi binary evaluates extensions through
 * jiti_static_loader, which cannot resolve external npm packages in-process.
 * Running the model in a plain `node` child also keeps ONNX RSS and CPU-bound
 * inference out of Pi's own process.
 *
 * Protocol: newline-delimited JSON on stdin/stdout. One request per line, one
 * response per line, paired by `id`. stdout carries only protocol frames.
 *
 *   {"id":1,"op":"ping"}                  -> {pong,pid,node,rssMB,loaded}
 *   {"id":2,"op":"warm"}                  -> {firstMs,rssMB,loaded}
 *   {"id":3,"op":"detect","text":"…"}     -> {spans,ms,rssMB}
 *   {"id":4,"op":"unload"}                -> {unloaded,loaded}
 *   {"id":5,"op":"shutdown"}              -> {bye} then exit
 *
 * Unsolicited frames: {"event":"ready",…} on startup, {"event":"fatal",…} if
 * src/models.mjs cannot be imported (then exit 70).
 */

import fs from 'node:fs';
import readline from 'node:readline';

const MAX_RESULT_JSON = 8 * 1024 * 1024;

const writeFrame = (frame) => {
  try {
    const line = JSON.stringify(frame);
    if (line.length > MAX_RESULT_JSON) {
      process.stdout.write(`${JSON.stringify({ id: frame.id ?? null, ok: false, error: 'response too large' })}\n`);
      return;
    }
    process.stdout.write(`${line}\n`);
  } catch (error) {
    try {
      process.stdout.write(
        `${JSON.stringify({ id: frame?.id ?? null, ok: false, error: `unserializable response: ${error?.message}` })}\n`,
      );
    } catch {
      /* give up */
    }
  }
};
for (const method of ['log', 'info', 'debug', 'warn']) {
  console[method] = (...args) => console.error(...args);
}

function rssMB() {
  try {
    const status = fs.readFileSync('/proc/self/status', 'utf8');
    const match = status.match(/VmRSS:\s+(\d+) kB/);
    return match ? Math.round(Number(match[1]) / 1024) : null;
  } catch {
    return Math.round(process.memoryUsage().rss / 1048576);
  }
}

let modelsModule = null;
async function getModels() {
  if (modelsModule) return modelsModule;
  const url = new URL('./models.mjs', import.meta.url).href;
  const imported = await import(url);
  const candidate = imported?.detectPii ? imported : (imported?.default ?? imported);
  if (typeof candidate?.detectPii !== 'function') {
    throw new Error('src/models.mjs does not export detectPii (is the install complete?)');
  }
  modelsModule = candidate;
  return modelsModule;
}

async function handle(request) {
  const models = await getModels();
  const op = String(request?.op ?? '');
  switch (op) {
    case 'ping':
      return {
        pong: true,
        pid: process.pid,
        node: process.version,
        rssMB: rssMB(),
        loaded: models.loadedModels?.() ?? [],
        info: models.modelInfo?.() ?? null,
      };
    case 'warm': {
      const t0 = performance.now();
      await models.detectPii('x');
      return { firstMs: Math.round(performance.now() - t0), rssMB: rssMB(), loaded: models.loadedModels?.() ?? [] };
    }
    case 'detect': {
      if (typeof request.text !== 'string') throw new TypeError('detect requires a string text');
      const t0 = performance.now();
      const spans = await models.detectPii(request.text);
      if (!Array.isArray(spans)) throw new TypeError('detectPii returned a non-array result');
      return { spans, ms: Math.round(performance.now() - t0), rssMB: rssMB() };
    }
    case 'unload': {
      const unloaded = await models.unloadModel();
      return { unloaded: unloaded !== false, loaded: models.loadedModels?.() ?? [], rssMB: rssMB() };
    }
    case 'shutdown':
      return { bye: true, __exit: true };
    default:
      throw new Error(`unknown op ${JSON.stringify(op)}`);
  }
}

async function main() {
  try {
    await getModels();
  } catch (error) {
    writeFrame({ event: 'fatal', error: String(error?.message ?? error).slice(0, 800) });
    setTimeout(() => process.exit(70), 20);
    return;
  }
  writeFrame({ event: 'ready', pid: process.pid, node: process.version, rssMB: rssMB() });

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  let chain = Promise.resolve();

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    chain = chain
      .then(async () => {
        let request;
        try {
          request = JSON.parse(trimmed);
        } catch {
          writeFrame({ id: null, ok: false, error: 'invalid JSON request' });
          return;
        }
        const id = request?.id ?? null;
        const started = performance.now();
        try {
          const result = await handle(request);
          const { __exit: shouldExit, ...payload } = result ?? {};
          writeFrame({ id, ok: true, ...payload, serverMs: Math.round(performance.now() - started) });
          if (shouldExit) setTimeout(() => process.exit(0), 10);
        } catch (error) {
          writeFrame({
            id,
            ok: false,
            error: String(error?.message ?? error).slice(0, 800),
            stack: String(error?.stack ?? '').split('\n').slice(0, 5).join(' | ').slice(0, 1200),
            rssMB: rssMB(),
          });
        }
      })
      .catch((error) => {
        writeFrame({ id: null, ok: false, error: `internal: ${error?.message ?? error}` });
      });
  });

  // Pi exited or the pipe closed: never linger.
  rl.on('close', () => process.exit(0));
  // If the parent dies without closing stdin (SIGKILL/process-group games),
  // reparenting to init is the signal to go away.
  try {
    const parentPid = process.ppid;
    setInterval(() => {
      if (process.ppid !== parentPid) process.exit(0);
    }, 2000).unref();
  } catch {
    /* ignore */
  }
  process.on('SIGTERM', () => process.exit(0));
  process.on('SIGINT', () => process.exit(0));
  process.on('uncaughtException', (error) => {
    writeFrame({ id: null, ok: false, error: `uncaught: ${error?.message ?? error}` });
    process.exit(70);
  });
}

main().catch((error) => {
  writeFrame({ event: 'fatal', error: String(error?.message ?? error).slice(0, 800) });
  process.exit(70);
});
