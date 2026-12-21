/**
 * privacy-gate observer client — opt-in, best-effort, in-memory only.
 *
 * Installed as <gate>/src/observer.mjs and called only at transformations the
 * gate actually commits. It never changes masking/restoration decisions: every
 * function is synchronous, catches its own errors, and is a no-op unless the
 * launch environment explicitly opts in.
 *
 * Environment (all required; anything missing/invalid means disabled):
 *   PRIVACY_GATE_OBSERVER=1
 *   PRIVACY_GATE_OBSERVER_PORT=<1-65535>       (listener is 127.0.0.1 only)
 *   PRIVACY_GATE_OBSERVER_TOKEN=<>=32 chars>   (high-entropy capability)
 *
 * Wire protocol (NDJSON over loopback TCP):
 *   client -> challenge {type:"challenge",v:1,nonce}
 *   server -> hello     {type:"hello",v:1,nonce,proof:HMAC(token,".../server-v1:"+nonce)}
 *   client -> auth      {type:"auth",v:1,nonce,proof:HMAC(token,".../client-v1:"+nonce)}
 *   client -> event {type:"event",v:1,kind,where,spans:[{token,value?}]}
 *
 * The client sends only a per-connection nonce before it verifies the server's
 * proof, so a stale port squatter cannot harvest values or replay an old proof.
 * The server accepts events only after checking the client proof. Values are
 * only ever sent to the local viewer; nothing is written to disk. Queues and
 * payloads are bounded and drops are best-effort.
 */

import net from "node:net";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const PROTOCOL_VERSION = 1;
const SERVER_LABEL = "privacy-gate-observer/server-v1";
const CLIENT_LABEL = "privacy-gate-observer/client-v1";

const MAX_QUEUE_EVENTS = 128;
const MAX_QUEUE_BYTES = 512 * 1024;
const MAX_EVENT_BYTES = 96 * 1024;
const MAX_SPANS = 128;
const MAX_VALUE_CHARS = 8192;
const MAX_WHERE_CHARS = 200;
const MAX_HELLO_BYTES = 16 * 1024;
const HANDSHAKE_TIMEOUT_MS = 5000;
const RECONNECT_MIN_MS = 250;
const RECONNECT_MAX_MS = 5000;

/** @type {{enabled:false}|{enabled:true,port:number,token:string}|null} */
let config = null;
let socket = null;
let state = "idle"; // idle | connecting | handshake | authenticated
let rx = "";
let handshakeNonce = "";
let queue = [];
let queuedBytes = 0;
let dropped = 0;
let reconnectTimer = null;
let reconnectAttempts = 0;
let blockedOnDrain = false;

function b64hmac(token, label, nonce) {
	return createHmac("sha256", token).update(`${label}:${nonce}`).digest("base64url");
}

function loadConfig() {
	if (config !== null) return config;
	config = { enabled: false };
	try {
		if (process.env.PRIVACY_GATE_OBSERVER !== "1") return config;
		const port = Number(process.env.PRIVACY_GATE_OBSERVER_PORT);
		const token = String(process.env.PRIVACY_GATE_OBSERVER_TOKEN ?? "");
		if (!Number.isInteger(port) || port < 1 || port > 65535) return config;
		if (token.length < 32) return config;
		config = {
			enabled: true,
			port,
			token,
		};
	} catch {
		config = { enabled: false };
	}
	return config;
}

function proofEqual(actual, expected) {
	try {
		if (typeof actual !== "string" || typeof expected !== "string") return false;
		const a = Buffer.from(actual, "base64url");
		const b = Buffer.from(expected, "base64url");
		return a.length === b.length && timingSafeEqual(a, b);
	} catch {
		return false;
	}
}

function boundedWhere(where) {
	return typeof where === "string" ? where.slice(0, MAX_WHERE_CHARS) : "";
}

/**
 * Build an event with hard caps. Normal secrets/PII are far below these limits;
 * oversized values are marked omitted rather than copied into a second large
 * buffer. No unchanged text or surrounding context is ever included.
 */
function buildEvent(kind, where, changes) {
	const spans = [];
	let omitted = 0;
	let bytes = 0;
	const list = Array.isArray(changes) ? changes : [];
	for (let i = 0; i < list.length; i++) {
		const change = list[i];
		if (!change || typeof change.token !== "string" || !change.token) {
			continue;
		}
		if (spans.length >= MAX_SPANS) {
			omitted += list.length - i;
			break;
		}
		const entry = { token: change.token };
		if (typeof change.value === "string") {
			if (change.value.length > MAX_VALUE_CHARS) {
				entry.valueOmitted = change.value.length;
			} else {
				entry.value = change.value;
				bytes += change.value.length;
			}
		} else {
			entry.valueOmitted = 0;
		}
		bytes += change.token.length + 48;
		if (bytes > MAX_EVENT_BYTES - 2048) {
			omitted += list.length - i;
			break;
		}
		spans.push(entry);
	}
	const event = { type: "event", v: PROTOCOL_VERSION, kind, where: boundedWhere(where), spans };
	if (omitted > 0) event.omitted = omitted;
	return event;
}

function dropOldestForRoom(incomingBytes) {
	while (queue.length > 0 && (queue.length >= MAX_QUEUE_EVENTS || queuedBytes + incomingBytes > MAX_QUEUE_BYTES)) {
		const item = queue.shift();
		queuedBytes -= item.bytes;
		dropped += 1;
	}
}

function enqueue(line) {
	const bytes = Buffer.byteLength(line);
	if (bytes > MAX_EVENT_BYTES + 2048) {
		dropped += 1;
		return;
	}
	dropOldestForRoom(bytes);
	if (queue.length >= MAX_QUEUE_EVENTS || queuedBytes + bytes > MAX_QUEUE_BYTES) {
		dropped += 1;
		return;
	}
	queue.push({ line, bytes });
	queuedBytes += bytes;
	ensureConnected();
}

function scheduleReconnect() {
	if (!loadConfig().enabled || reconnectTimer) return;
	const delay = Math.min(RECONNECT_MAX_MS, RECONNECT_MIN_MS * 2 ** Math.min(reconnectAttempts, 5));
	reconnectAttempts += 1;
	reconnectTimer = setTimeout(() => {
		reconnectTimer = null;
		ensureConnected();
	}, delay);
	reconnectTimer.unref?.();
}

function discardSocket(reconnect) {
	const current = socket;
	socket = null;
	state = "idle";
	rx = "";
	handshakeNonce = "";
	blockedOnDrain = false;
	if (current) {
		try {
			current.removeAllListeners();
			current.on("error", () => {});
			current.destroy();
		} catch {
			/* ignore */
		}
	}
	if (reconnect) scheduleReconnect();
}

function flush() {
	if (state !== "authenticated" || !socket || socket.destroyed || blockedOnDrain) return;
	try {
		if (dropped > 0) {
			const notice = `${JSON.stringify({ type: "notice", v: PROTOCOL_VERSION, kind: "overflow", dropped })}\n`;
			dropped = 0;
			if (!socket.write(notice)) {
				blockedOnDrain = true;
				socket.once("drain", () => {
					blockedOnDrain = false;
					flush();
				});
				return;
			}
		}
		while (queue.length > 0) {
			const item = queue.shift();
			queuedBytes -= item.bytes;
			if (!socket.write(item.line)) {
				blockedOnDrain = true;
				socket.once("drain", () => {
					blockedOnDrain = false;
					flush();
				});
				return;
			}
		}
	} catch {
		discardSocket(true);
	}
}

function onData(chunk) {
	if (!socket) return;
	if (state === "authenticated") return; // server sends no post-auth data
	rx += chunk.toString("utf8");
	if (rx.length > MAX_HELLO_BYTES) {
		discardSocket(true);
		return;
	}
	const newline = rx.indexOf("\n");
	if (newline < 0) return;
	const line = rx.slice(0, newline);
	rx = rx.slice(newline + 1);
	let hello = null;
	try {
		hello = JSON.parse(line);
	} catch {
		hello = null;
	}
	const cfg = loadConfig();
	if (
		!hello ||
		hello.type !== "hello" ||
		hello.v !== PROTOCOL_VERSION ||
		hello.nonce !== handshakeNonce ||
		!proofEqual(hello.proof, b64hmac(cfg.token, SERVER_LABEL, handshakeNonce))
	) {
		discardSocket(true);
		return;
	}
	state = "authenticated";
	try {
		socket.setTimeout(0);
		socket.write(
			`${JSON.stringify({ type: "auth", v: PROTOCOL_VERSION, nonce: handshakeNonce, proof: b64hmac(cfg.token, CLIENT_LABEL, handshakeNonce) })}\n`,
		);
		reconnectAttempts = 0;
		flush();
	} catch {
		discardSocket(true);
	}
}

function ensureConnected() {
	const cfg = loadConfig();
	if (!cfg.enabled || socket || reconnectTimer) return;
	state = "connecting";
	rx = "";
	let current;
	try {
		current = net.createConnection({ host: "127.0.0.1", port: cfg.port });
	} catch {
		state = "idle";
		scheduleReconnect();
		return;
	}
	socket = current;
	try {
		handshakeNonce = randomBytes(18).toString("base64url");
		current.unref?.();
		current.setNoDelay?.(true);
		current.setTimeout(HANDSHAKE_TIMEOUT_MS, () => {
			if (socket === current && state !== "authenticated") discardSocket(true);
		});
		current.once("connect", () => {
			if (socket !== current) return;
			state = "handshake";
			try {
				current.write(
					`${JSON.stringify({ type: "challenge", v: PROTOCOL_VERSION, nonce: handshakeNonce })}\n`,
				);
			} catch {
				discardSocket(true);
			}
		});
		current.on("data", onData);
		current.once("error", () => {
			if (socket === current) discardSocket(true);
		});
		current.once("close", () => {
			if (socket === current) discardSocket(true);
		});
	} catch {
		discardSocket(true);
	}
}

function emit(kind, where, changes) {
	try {
		const cfg = loadConfig();
		if (!cfg.enabled) return;
		const line = `${JSON.stringify(buildEvent(kind, where, changes))}\n`;
		enqueue(line);
	} catch {
		/* observation must never affect the gate */
	}
}

/** @param {string} where @param {Array<{token:string,value:string}>} changes */
export function emitMasked(where, changes) {
	emit("masked", where, changes);
}

/** @param {string} where @param {Array<{token:string,value:string}>} changes */
export function emitRestored(where, changes) {
	emit("restored", where, changes);
}

/** Fail-closed placeholder replaced the whole request: no values are sent. */
export function emitWithheld(where) {
	emit("withheld", where, []);
}

/** A local action tool was blocked by the gate: no values are sent. */
export function emitBlocked(where) {
	emit("blocked", where, []);
}

/** Stop the observer for process/session shutdown. A later emit reconnects. */
export function closeObserver() {
	try {
		if (reconnectTimer) {
			clearTimeout(reconnectTimer);
			reconnectTimer = null;
		}
		queue = [];
		queuedBytes = 0;
		dropped = 0;
		discardSocket(false);
	} catch {
		/* observation must never affect the gate */
	}
}
