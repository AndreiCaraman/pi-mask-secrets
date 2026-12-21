/**
 * sidecar.mjs — NDJSON client for the gv model child process.
 *
 * Owned by the extension. The compiled Pi binary cannot load external npm
 * packages in-process, so ONNX/tokenizers run here, in a plain `node` child.
 * The client is intentionally small and fail-closed: a pending request is
 * always resolved, rejected, or killed on timeout; stop() is idempotent and
 * leaves no orphan behind.
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';

export const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
export const DEFAULT_READY_TIMEOUT_MS = 20_000;
const STOP_GRACE_MS = 100;
const STDERR_CAP = 4000;

export function resolveNodeExecutable(env = process.env) {
  const configured = String(env.PII_GATE_NODE ?? '').trim();
  if (configured) return configured;
  return process.platform === 'win32' ? 'node.exe' : 'node';
}

/** Child env deliberately excludes the parent's credentials and unrelated state. */
export function minimalNodeEnv(source = process.env, threads = 8) {
  const env = {};
  for (const key of ['PATH', 'LANG', 'LC_ALL', 'TMPDIR', 'TMP', 'TEMP', 'SystemRoot', 'WINDIR', 'PATHEXT']) {
    if (typeof source[key] === 'string' && source[key]) env[key] = source[key];
  }
  env.PRIVACY_GATE_THREADS = String(Math.max(1, Number(threads) || 8));
  return env;
}

function waitForExit(child, ms) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    let done = false;
    const finish = (value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      child.off('exit', onExit);
      resolve(value);
    };
    const onExit = () => finish(true);
    const timer = setTimeout(() => finish(false), ms);
    child.once('exit', onExit);
  });
}

export function createSidecarClient({
  scriptPath,
  cwd,
  nodePath,
  getThreads = () => 8,
  requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
  readyTimeoutMs = DEFAULT_READY_TIMEOUT_MS,
}) {
  const state = {
    proc: null,
    ready: false,
    pid: null,
    buffer: '',
    nextId: 0,
    pending: new Map(),
    stderr: '',
    lastError: '',
    startedAt: 0,
    lastWarmMs: null,
    lastDetectMs: null,
    generation: 0,
    nodePath: nodePath ?? resolveNodeExecutable(),
    scriptPath,
  };
  let starting = null;
  let stopping = null;
  let startDeferred = null;

  const stderrTail = (chars = 400) => {
    const text = state.stderr.trim();
    if (!text) return '';
    return text.length > chars ? `…${text.slice(-chars)}` : text;
  };

  function settleStart(gen, error) {
    if (!startDeferred || startDeferred.gen !== gen) return;
    const deferred = startDeferred;
    startDeferred = null;
    clearTimeout(deferred.timer);
    if (error) deferred.reject(error);
    else deferred.resolve();
  }

  function rejectPending(gen, error) {
    for (const [id, pending] of state.pending) {
      if (pending.gen !== gen) continue;
      clearTimeout(pending.timer);
      state.pending.delete(id);
      pending.reject(error);
    }
  }

  function kill(child) {
    try {
      child.kill('SIGKILL');
    } catch {
      /* already gone */
    }
  }

  /**
   * Detach ownership and advance the generation. Every callback is scoped by
   * generation + child identity, so an old child's late exit/ready/stderr can
   * never touch the replacement child.
   */
  function invalidateCurrent(gen) {
    if (gen !== state.generation) return null;
    const child = state.proc;
    state.proc = null;
    state.ready = false;
    state.pid = null;
    state.buffer = '';
    state.generation += 1;
    return child;
  }

  /** Abort the current child during startup/timeout: settle, detach, kill. */
  function abortStart(gen, error) {
    if (gen !== state.generation) return;
    const message = error instanceof Error ? error.message : String(error);
    state.lastError = message;
    state.ready = false;
    settleStart(gen, error instanceof Error ? error : new Error(message));
    const child = invalidateCurrent(gen);
    rejectPending(gen, error instanceof Error ? error : new Error(message));
    if (child) kill(child);
  }

  function onLine(child, gen, line) {
    if (gen !== state.generation || state.proc !== child) return;
    const trimmed = line.trim();
    if (!trimmed) return;
    let frame;
    try {
      frame = JSON.parse(trimmed);
    } catch {
      state.stderr = `${state.stderr}\n[protocol] ${trimmed.slice(0, 200)}`.slice(-STDERR_CAP);
      return;
    }
    if (frame && typeof frame.event === 'string') {
      if (frame.event === 'ready') {
        if (!startDeferred || startDeferred.gen !== gen || startDeferred.child !== child) return; // late duplicate
        state.ready = true;
        state.startedAt = Date.now();
        if (Number.isFinite(Number(frame.pid))) state.pid = Number(frame.pid);
        settleStart(gen, null);
      } else if (frame.event === 'fatal') {
        abortStart(gen, new Error(`model sidecar fatal: ${String(frame.error ?? 'unknown').slice(0, 500)}`));
      }
      return;
    }
    const id = Number(frame?.id);
    if (!Number.isInteger(id)) return;
    const pending = state.pending.get(id);
    if (!pending || pending.gen !== gen) return;
    state.pending.delete(id);
    clearTimeout(pending.timer);
    if (frame?.ok) {
      pending.resolve(frame);
    } else {
      const detail = frame?.stack ? ` (${String(frame.stack).slice(0, 300)})` : '';
      pending.reject(new Error(`${String(frame?.error ?? 'sidecar error').slice(0, 400)}${detail}`));
    }
  }

  function onExit(child, gen, code, signal) {
    const suffix = stderrTail(200);
    const exitError = new Error(
      `model sidecar exited during a request (code=${code}, signal=${signal})${suffix ? `: ${suffix}` : ''}`,
    );
    if (gen !== state.generation || state.proc !== child) {
      // Stale child: it may only reject requests that belonged to its own generation.
      rejectPending(gen, exitError);
      return;
    }
    state.proc = null;
    state.ready = false;
    state.pid = null;
    state.buffer = '';
    if (!startDeferred || startDeferred.gen !== gen) {
      state.lastError = state.lastError || `model sidecar exited (code=${code}, signal=${signal})`;
    }
    const startupReason = state.lastError || `model sidecar exited during startup (code=${code}, signal=${signal})`;
    settleStart(gen, new Error(startupReason));
    rejectPending(gen, exitError);
  }

  async function start() {
    if (state.ready && state.proc) return;
    if (starting) return starting;
    if (stopping) await stopping;
    if (state.ready && state.proc) return;

    // A previous timeout/crash may have left a dead/unready child behind.
    // Kill and detach it before spawning the replacement.
    if (state.proc) {
      const oldGen = state.generation;
      const old = invalidateCurrent(oldGen);
      const replaced = new Error('model sidecar was replaced before becoming ready');
      rejectPending(oldGen, replaced);
      settleStart(oldGen, replaced);
      if (old) kill(old);
    }

    if (!scriptPath) throw new Error('model-sidecar script path is unresolved');
    if (!fs.existsSync(scriptPath)) throw new Error(`model-sidecar script missing: ${scriptPath}`);

    starting = (async () => {
      state.lastError = '';
      state.stderr = '';
      state.buffer = '';
      const gen = state.generation + 1;
      state.generation = gen;
      let child;
      try {
        child = spawn(state.nodePath, [scriptPath], {
          cwd: cwd ?? undefined,
          stdio: ['pipe', 'pipe', 'pipe'],
          env: minimalNodeEnv(process.env, getThreads()),
        });
      } catch (error) {
        state.lastError = `model sidecar spawn failed: ${error.message}`;
        throw error;
      }
      state.proc = child;
      state.pid = child.pid ?? null;
      state.ready = false;

      const ready = new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          abortStart(gen, new Error(`model sidecar did not become ready within ${Math.round(readyTimeoutMs / 1000)}s`));
        }, readyTimeoutMs);
        startDeferred = { gen, child, resolve, reject, timer };
      });

      child.stdin?.on('error', () => {
        /* late EPIPE is reported by the request/exit handlers */
      });
      child.stdout?.setEncoding?.('utf8');
      child.stderr?.setEncoding?.('utf8');
      child.stdout?.on('data', (chunk) => {
        if (gen !== state.generation || state.proc !== child) return;
        state.buffer += chunk;
        let index = state.buffer.indexOf('\n');
        while (index >= 0) {
          const line = state.buffer.slice(0, index);
          state.buffer = state.buffer.slice(index + 1);
          onLine(child, gen, line);
          index = state.buffer.indexOf('\n');
        }
      });
      child.stderr?.on('data', (chunk) => {
        if (gen !== state.generation || state.proc !== child) return;
        state.stderr = `${state.stderr}${chunk}`.slice(-STDERR_CAP);
      });
      child.on('exit', (code, signal) => onExit(child, gen, code, signal));
      child.on('error', (error) => {
        if (gen !== state.generation || state.proc !== child) return;
        state.lastError = `model sidecar spawn failed: ${error.message}`;
        abortStart(gen, error);
      });
      await ready;
    })();

    try {
      await starting;
    } finally {
      starting = null;
    }
  }

  async function request(op, payload = {}, options = {}) {
    await start();
    const child = state.proc;
    const gen = state.generation;
    if (!child || !child.stdin) throw new Error(`model sidecar is not running (${state.lastError || 'no process'})`);
    const id = ++state.nextId;
    const line = `${JSON.stringify({ id, op, ...payload })}\n`;
    const timeoutMs = options.timeoutMs ?? requestTimeoutMs;

    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        state.pending.delete(id);
        fn(value);
      };
      const failRequest = (error, { killChild = false } = {}) => {
        finish(reject, error);
        if (gen === state.generation && state.proc === child) {
          state.lastError = error.message;
          const old = invalidateCurrent(gen);
          rejectPending(gen, error);
          if (old && killChild) kill(old);
        }
      };
      const timer = setTimeout(() => {
        const error = new Error(`model sidecar did not answer "${op}" within ${Math.round(timeoutMs / 1000)}s`);
        failRequest(error, { killChild: true });
      }, timeoutMs);
      state.pending.set(id, {
        gen,
        resolve: (frame) => finish(resolve, frame),
        reject: (error) => finish(reject, error),
        timer,
        op,
      });
      try {
        child.stdin.write(line, (error) => {
          if (error) failRequest(new Error(`could not write to the model sidecar: ${error.message}`), { killChild: true });
        });
      } catch (error) {
        failRequest(new Error(`could not write to the model sidecar: ${error.message}`), { killChild: true });
      }
    });
  }

  async function stop() {
    if (stopping) return stopping;
    stopping = (async () => {
      const gen = state.generation;
      const child = state.proc;
      state.proc = null;
      state.ready = false;
      state.pid = null;
      state.buffer = '';
      state.generation += 1;
      const stopped = new Error('model sidecar stopped');
      rejectPending(gen, stopped);
      settleStart(gen, new Error('model sidecar stopped during startup'));
      if (!child) return;
      try {
        if (child.stdin?.writable) child.stdin.write(`${JSON.stringify({ id: ++state.nextId, op: 'shutdown' })}\n`);
      } catch {
        /* already closed */
      }
      if (!(await waitForExit(child, STOP_GRACE_MS))) {
        try {
          child.kill('SIGTERM');
        } catch {
          /* already gone */
        }
        if (!(await waitForExit(child, STOP_GRACE_MS))) {
          kill(child);
          if (!(await waitForExit(child, 500))) {
            state.lastError = 'model sidecar did not exit after SIGKILL';
          }
        }
      }
    })().finally(() => {
      stopping = null;
    });
    return stopping;
  }

  function status() {
    return {
      running: Boolean(state.proc && state.ready),
      pid: state.pid,
      nodePath: state.nodePath,
      scriptPath: state.scriptPath,
      lastError: state.lastError,
      stderr: stderrTail(400),
      startedAt: state.startedAt,
      lastWarmMs: state.lastWarmMs,
      lastDetectMs: state.lastDetectMs,
    };
  }

  return { start, request, stop, status, state };
}
