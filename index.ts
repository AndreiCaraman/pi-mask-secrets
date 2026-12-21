/**
 * privacy-gate — a Pi extension that stops secrets and (optionally) PII from
 * leaving the machine.
 *
 * HOOK MAP
 *   session_start    load config, create the TokenMap and sidecar client
 *   context          mask user / toolResult / assistant text; fail closed on any detector error
 *   message_end      restore [CATEGORY_N] tokens in finalized assistant text
 *   tool_call        restore known tokens in-place, then block unresolved placeholders before local write/shell execution
 *   session_shutdown stop the sidecar idempotently and clear status
 *
 * Detectors: betterleaks secrets (always) > checksums (always) > gv ONNX PII (opt-in)
 * Commands:  /pii, /pii on, /pii off
 * Config:    <extension>/config.json
 *
 * Pi's jiti loader injects a CommonJS require with the real extension __dirname.
 * This file deliberately never touches import.meta; the test harness supplies the
 * same primitive via createRequire().
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
// @ts-ignore -- plain .mjs sibling; jiti transpiles without type checking
import { LOCAL_ACTION_TOOL_NAMES, MASK_MIN_MODEL_SCORE, UNMAPPED_TOKEN_REASON, applyReplacements, findTokens, fmtCount, isMaskableConfidence, normalizeConfig, piiPolicy, resolveSpans, scoreToConfidence, shouldMaskRole, truncate } from "./src/policy.mjs";
// @ts-ignore -- plain .mjs sibling; jiti transpiles without type checking
import { closeObserver, emitBlocked, emitMasked, emitRestored, emitWithheld } from "./src/observer.mjs";
// @ts-ignore -- plain .mjs sibling; jiti transpiles without type checking
import { createSidecarClient, resolveNodeExecutable } from "./src/sidecar.mjs";

const VERSION = "0.3.0";
const STATUS_KEY = "privacy-gate";
const CACHE_MAX = 256;
const WARM_TIMEOUT_MS = 60_000;
const CONFIG_FILE = "config.json";
const PLACEHOLDER_TEXT =
	"privacy-gate: this request was withheld because a privacy detector failed. No conversation content was sent.";

/* ------------------------------------------------------------------ *
 * Minimal structural types (no SDK import)
 * ------------------------------------------------------------------ */

type NotifyType = "info" | "warning" | "error";
type Confidence = "low" | "medium" | "high";

interface UILike {
	notify?(message: string, type?: NotifyType): void;
	setStatus?(key: string, text: string | undefined): void;
}

interface CtxLike {
	ui?: UILike;
	hasUI?: boolean;
	cwd?: string;
	sessionManager?: {
		getSessionId?(): string;
		getBranch?(): unknown[];
	};
}

interface TextBlockLike {
	index: number;
	text: string;
}

interface FindingSpan {
	category: string;
	start: number;
	end: number;
	source: "secrets" | "checksums" | "model";
	confidence: Confidence;
	ruleId: string;
	score?: number;
	detail?: string;
}

interface ObserverChange {
	token: string;
	value: string;
}

interface GateConfig {
	enabled: boolean;
	ortThreads: number;
}

interface TokenMapLike {
	tokenFor(category: string, value: string): string;
	restore(text: string): string;
	hasUnmappedTokens(text: string): string[];
}

interface GateState {
	ready: boolean;
	sessionId: string;
	map: TokenMapLike | null;
	mapSource: "contract" | "fallback" | "none";
	secretsOk: boolean;
	checksumsOk: boolean;
	modelOk: boolean;
	armed: boolean;
	checksumFindings: number;
	modelBelowThreshold: number;
	lowConfidence: number;
	masked: number;
	counts: Record<string, number>;
	unmappedSeen: Map<string, number>;
	notified: Set<string>;
	lastFailure: string;
	config: GateConfig;
	configPath: string;
	configLoaded: boolean;
	sidecar: any | null;
}

interface CommandDef {
	description?: string;
	getArgumentCompletions?(prefix: string): Array<{ value: string; label?: string }> | null;
	handler(args: string, ctx: CtxLike): Promise<void> | void;
}

interface ExtensionApiLike {
	on(event: string, handler: (event: any, ctx: CtxLike) => unknown): unknown;
	registerCommand(name: string, def: CommandDef): unknown;
}

/* ------------------------------------------------------------------ *
 * State
 * ------------------------------------------------------------------ */

function freshState(sessionId = ""): GateState {
	return {
		ready: false,
		sessionId,
		map: null,
		mapSource: "none",
		secretsOk: true,
		checksumsOk: true,
		modelOk: true,
		armed: false,
		checksumFindings: 0,
		modelBelowThreshold: 0,
		lowConfidence: 0,
		masked: 0,
		counts: {},
		unmappedSeen: new Map(),
		notified: new Set(),
		lastFailure: "",
		config: normalizeConfig(null) as GateConfig,
		configPath: "",
		configLoaded: false,
		sidecar: null,
	};
}

let state: GateState = freshState();

/** Complete, successful masked-text memo only. Cleared on every detector failure. */
const textCache = new Map<string, { masked: string; changes: ObserverChange[] }>();

/* ------------------------------------------------------------------ *
 * Tiny utilities
 * ------------------------------------------------------------------ */

const errText = (error: unknown) => (error instanceof Error ? error.message : String(error));

function notify(ctx: CtxLike, message: string, type: NotifyType = "info"): void {
	try {
		ctx?.ui?.notify?.(message, type);
	} catch {
		/* no UI (print/json mode) */
	}
}

function notifyOnce(key: string, ctx: CtxLike, message: string, type: NotifyType = "warning"): void {
	try {
		if (state.notified.has(key)) return;
		state.notified.add(key);
	} catch {
		/* ignore */
	}
	notify(ctx, message, type);
}

function setStatus(ctx: CtxLike, text: string | undefined): void {
	try {
		ctx?.ui?.setStatus?.(STATUS_KEY, text);
	} catch {
		/* ignore */
	}
}

function statusText(): string | undefined {
	if (!state.map || !state.secretsOk || !state.checksumsOk || (state.armed && !state.modelOk)) {
		return "⚠️ privacy-gate degraded";
	}
	return undefined;
}

function refreshStatus(ctx: CtxLike): void {
	setStatus(ctx, statusText());
}

function tildify(file: string): string {
	try {
		const home = os.homedir();
		return home && file.startsWith(home) ? `~${file.slice(home.length)}` : file;
	} catch {
		return file;
	}
}

function describeConfigPath(): string {
	return state.configPath ? tildify(state.configPath) : "config.json";
}

/* ------------------------------------------------------------------ *
 * Sibling module loading
 * ------------------------------------------------------------------ */

const siblingCache = new Map<string, unknown>();
const siblingErrors = new Map<string, string>();
let checksumModule: any = null;

const siblingRequire: ((specifier: string) => any) | null = (() => {
	try {
		return typeof require === "function" ? (require as (specifier: string) => any) : null;
	} catch {
		return null;
	}
})();

let extensionRootCache: string | null = null;
function extensionRoot(): string {
	if (extensionRootCache) return extensionRootCache;
	try {
		const resolver: any = siblingRequire;
		if (resolver && typeof resolver.resolve === "function") {
			const policy = String(resolver.resolve("./src/policy.mjs"));
			extensionRootCache = path.dirname(path.dirname(policy));
			return extensionRootCache;
		}
	} catch {
		/* fall through */
	}
	try {
		if (typeof __dirname === "string" && __dirname) {
			extensionRootCache = __dirname;
			return extensionRootCache;
		}
	} catch {
		/* ignore */
	}
	throw new Error(
		"cannot establish the real extension root (no require.resolve or __dirname); refusing the unsafe cwd fallback",
	);
}

function configFilePath(): string {
	return path.join(extensionRoot(), CONFIG_FILE);
}

async function loadSibling(rel: string): Promise<any | null> {
	if (siblingCache.has(rel)) return siblingCache.get(rel) as any;
	const specifier = `./${rel}`;
	let module: any = null;
	if (!siblingRequire) {
		siblingErrors.set(rel, "host provides no CommonJS require (plain ESM import?)");
	} else {
		try {
			module = siblingRequire(specifier);
		} catch (error) {
			siblingErrors.set(rel, errText(error));
		}
	}
	if (!module) {
		siblingCache.set(rel, null);
		return null;
	}
	const named = module.scanSecrets ?? module.scanChecksummed ?? module.TokenMap;
	siblingCache.set(rel, named ? module : (module.default ?? module));
	return siblingCache.get(rel) as any;
}

function siblingError(rel: string): string {
	return siblingErrors.get(rel) ?? "module not found";
}

/* ------------------------------------------------------------------ *
 * Configuration (<extension>/config.json)
 * ------------------------------------------------------------------ */

function refreshConfig(ctx?: CtxLike): void {
	let parsed: unknown = null;
	let filePresent = false;
	const file = configFilePath();
	let raw: string | null = null;
	try {
		raw = fs.readFileSync(file, "utf8");
		filePresent = true;
	} catch (error) {
		const code = (error as NodeJS.ErrnoException)?.code;
		if (code && code !== "ENOENT" && ctx) {
			notifyOnce("config:broken", ctx, `privacy-gate: could not read ${tildify(file)} — using defaults`, "warning");
		}
	}
	if (raw !== null) {
		try {
			parsed = JSON.parse(raw);
		} catch (error) {
			if (ctx) {
				notifyOnce(
					"config:broken",
					ctx,
					`privacy-gate: ${tildify(file)} is not valid JSON — using defaults (${truncate(errText(error), 120)})`,
					"warning",
				);
			}
		}
	}
	state.config = normalizeConfig(parsed) as GateConfig;
	state.configPath = file;
	state.configLoaded = filePresent;
}

/* ------------------------------------------------------------------ *
 * Token map
 * ------------------------------------------------------------------ */

function createFallbackMap(sessionId: string): TokenMapLike {
	const byKey = new Map<string, string>();
	const byToken = new Map<string, string>();
	const counters = new Map<string, number>();
	const tokenPattern = /\[[A-Z_]+_\d+\]/g;
	return {
		tokenFor(category: string, value: string): string {
			const cat = String(category || "SECRET").toUpperCase();
			const raw = String(value ?? "");
			const key = `${cat}\u0000${raw}`;
			const existing = byKey.get(key);
			if (existing) return existing;
			const n = (counters.get(cat) ?? 0) + 1;
			counters.set(cat, n);
			const token = `[${cat}_${n}]`;
			byKey.set(key, token);
			byToken.set(token, raw);
			return token;
		},
		restore(text: string): string {
			const src = String(text ?? "");
			if (!src || byToken.size === 0) return src;
			return src.replace(tokenPattern, (match) => byToken.get(match) ?? match);
		},
		hasUnmappedTokens(text: string): string[] {
			const out: string[] = [];
			for (const match of String(text ?? "").matchAll(tokenPattern)) {
				if (!byToken.has(match[0]) && !out.includes(match[0])) out.push(match[0]);
			}
			return out;
		},
	};
}

async function createMap(sessionId: string): Promise<{ map: TokenMapLike | null; source: GateState["mapSource"] }> {
	try {
		const mod = await loadSibling("src/map.mjs");
		const Ctor = mod?.TokenMap;
		if (typeof Ctor === "function") {
			const instance = new Ctor(sessionId);
			if (instance && typeof instance.tokenFor === "function" && typeof instance.restore === "function") {
				return { map: instance as TokenMapLike, source: "contract" };
			}
		}
		if (mod && typeof mod.tokenFor === "function" && typeof mod.restore === "function") {
			return { map: mod as TokenMapLike, source: "contract" };
		}
	} catch (error) {
		siblingErrors.set("src/map.mjs", errText(error));
	}
	return { map: createFallbackMap(sessionId), source: "fallback" };
}

/* ------------------------------------------------------------------ *
 * Sidecar lifecycle
 * ------------------------------------------------------------------ */

function ensureSidecar(): any {
	if (!state.sidecar) {
		state.sidecar = createSidecarClient({
			scriptPath: path.join(extensionRoot(), "src", "model-server.mjs"),
			cwd: extensionRoot(),
			nodePath: resolveNodeExecutable(),
			getThreads: () => state.config.ortThreads,
		});
	}
	return state.sidecar;
}

async function stopSidecar(): Promise<void> {
	const client = state.sidecar;
	if (!client) return;
	await client.stop();
}

async function warmModel(): Promise<any> {
	const client = ensureSidecar();
	const reply = await client.request("warm", {}, { timeoutMs: WARM_TIMEOUT_MS });
	if (Number.isFinite(Number(reply?.firstMs))) client.state.lastWarmMs = Number(reply.firstMs);
	return reply;
}

async function detectModel(text: string): Promise<any[]> {
	const client = ensureSidecar();
	const reply = await client.request("detect", { text });
	if (Number.isFinite(Number(reply?.ms))) client.state.lastDetectMs = Number(reply.ms);
	if (!Array.isArray(reply?.spans)) throw new Error("model sidecar returned no span list");
	return reply.spans;
}

/* ------------------------------------------------------------------ *
 * Session lifecycle
 * ------------------------------------------------------------------ */

function currentSessionId(ctx: CtxLike): string {
	try {
		const id = ctx?.sessionManager?.getSessionId?.();
		if (id) return String(id);
	} catch {
		/* ignore */
	}
	return "";
}

async function startSession(ctx: CtxLike, sessionId: string): Promise<void> {
	// Reload/switch normally goes through session_shutdown; stop defensively first.
	if (state.sidecar) {
		try {
			await stopSidecar();
		} catch {
			/* ignore */
		}
	}
	state = freshState(sessionId || "unknown");
	textCache.clear();
	refreshConfig(ctx);
	state.configPath = configFilePath();
	state.armed = state.config.enabled;
	state.sidecar = ensureSidecar();
	const created = await createMap(state.sessionId);
	state.map = created.map;
	state.mapSource = created.source;
	state.ready = true;

	if (created.source === "fallback") {
		notifyOnce(
			"map:fallback",
			ctx,
			`privacy-gate: src/map.mjs unavailable (${truncate(siblingError("src/map.mjs"), 120)}) — using the built-in in-memory token map`,
			"warning",
		);
	}
	if (!created.map) notifyOnce("map:none", ctx, "privacy-gate: no token map — requests will be withheld", "error");
	if (state.armed) notifyOnce("pii:config-armed", ctx, "privacy-gate: pii armed from config.json (gv)", "info");
	refreshStatus(ctx);
}

async function ensureSession(ctx: CtxLike): Promise<void> {
	const id = currentSessionId(ctx);
	if (state.ready && (!id || id === state.sessionId)) return;
	await startSession(ctx, id);
}

/* ------------------------------------------------------------------ *
 * Span normalisation
 * ------------------------------------------------------------------ */

function normalizeSecretFinding(raw: any, text: string): FindingSpan | null {
	if (!raw || typeof raw !== "object") return null;
	const start = Number(raw.start);
	const end = Number(raw.end);
	if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
	if (start < 0 || end <= start || end > text.length) return null;
	const rawCategory = String(raw.category ?? "SECRET").toUpperCase();
	const category = rawCategory === "ACCOUNT_NUMBER" ? "ACCOUNT_NUMBER" : "SECRET";
	let confidence = String(raw.confidence ?? "").toLowerCase();
	if (confidence !== "low" && confidence !== "medium" && confidence !== "high") confidence = "medium";
	return {
		category,
		start,
		end,
		source: "secrets",
		confidence: confidence as Confidence,
		ruleId: String(raw.ruleId ?? category),
	};
}

function normalizeModelFinding(raw: any, text: string): FindingSpan | null {
	if (!raw || typeof raw !== "object") return null;
	const policy = piiPolicy(raw.label);
	if (!policy || !policy.mask) return null;
	const start = Number(raw.start);
	const end = Number(raw.end);
	if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) return null;
	if (start < 0 || end > text.length) return null;
	const score = Number(raw.score);
	if (Number.isFinite(score) && score < MASK_MIN_MODEL_SCORE) {
		state.modelBelowThreshold += 1;
		return null;
	}
	return {
		category: policy.token,
		start,
		end,
		source: "model",
		confidence: scoreToConfidence(score),
		ruleId: String(raw.label ?? policy.token),
		score: Number.isFinite(score) ? score : undefined,
	};
}

function normalizeChecksumFinding(raw: any, text: string): FindingSpan | null {
	if (!raw || typeof raw !== "object") return null;
	const start = Number(raw.start);
	const end = Number(raw.end);
	if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
	if (start < 0 || end <= start || end > text.length) return null;
	const policy = piiPolicy(raw.label);
	if (!policy || !policy.mask) return null;
	return {
		category: policy.token,
		start,
		end,
		source: "checksums",
		confidence: "high",
		ruleId: String(raw.kind ?? raw.label ?? policy.token),
		detail: raw.reason ? String(raw.reason) : undefined,
	};
}

function collectChecksumSpans(text: string, ctx: CtxLike): FindingSpan[] {
	const spans: FindingSpan[] = [];
	const checksums = checksumModule;
	const scan =
		typeof checksums?.scanChecksummed === "function"
			? checksums.scanChecksummed
			: typeof checksums === "function"
				? checksums
				: null;
	if (!scan) {
		state.checksumsOk = false;
		refreshStatus(ctx);
		throw new Error(`checksum detector unavailable: ${siblingError("src/checksums.mjs")}`);
	}
	let findings: any[];
	try {
		findings = scan(text);
	} catch (error) {
		state.checksumsOk = false;
		refreshStatus(ctx);
		throw new Error(`checksum detector failed: ${truncate(errText(error), 300)}`);
	}
	if (!Array.isArray(findings)) {
		state.checksumsOk = false;
		refreshStatus(ctx);
		throw new Error("checksum detector returned an invalid result");
	}
	for (const raw of findings) {
		const span = normalizeChecksumFinding(raw, text);
		if (!span) continue;
		spans.push(span);
		state.checksumFindings += 1;
	}
	if (!state.checksumsOk) {
		state.checksumsOk = true;
		refreshStatus(ctx);
	}
	return spans;
}

/* ------------------------------------------------------------------ *
 * Unmapped tokens
 * ------------------------------------------------------------------ */

function unmappedTokens(tokens: string[], text: string, ctx?: CtxLike): string[] {
	const map = state.map;
	if (!map) return tokens;
	try {
		if (typeof map.hasUnmappedTokens === "function") {
			const found = map.hasUnmappedTokens(text);
			if (Array.isArray(found)) {
				const set = new Set<string>();
				for (const token of found) {
					if (typeof token === "string" && tokens.includes(token)) set.add(token);
				}
				return [...set];
			}
		}
	} catch (error) {
		if (ctx) notify(ctx, `privacy-gate: token-map lookup failed — ${truncate(errText(error), 160)}`, "error");
	}
	return tokens.filter((token) => {
		try {
			return map.restore(token) === token;
		} catch {
			return true;
		}
	});
}

function noteUnmapped(text: string, role: string, ctx: CtxLike): void {
	const tokens = findTokens(text);
	if (tokens.length === 0) return;
	const unmapped = unmappedTokens(tokens, text, ctx);
	if (unmapped.length === 0) return;
	for (const token of unmapped) state.unmappedSeen.set(token, (state.unmappedSeen.get(token) ?? 0) + 1);
	notifyOnce(
		`unmapped:${unmapped[0]}`,
		ctx,
		`privacy-gate: outbound text carries token(s) this session's map does not know: ${unmapped.slice(0, 3).join(", ")}`,
		"warning",
	);
}

/* ------------------------------------------------------------------ *
 * Masking
 * ------------------------------------------------------------------ */

function cacheKey(scope: string, role: string, text: string): string {
	const digest = createHash("sha256").update(text).digest("hex").slice(0, 32);
	return `${scope}|${role}|${digest}`;
}

function cacheGet(key: string): { masked: string; changes: ObserverChange[] } | undefined {
	const hit = textCache.get(key);
	if (hit === undefined) return undefined;
	textCache.delete(key);
	textCache.set(key, hit);
	return hit;
}

function cacheSet(key: string, value: { masked: string; changes: ObserverChange[] }): void {
	if (textCache.size >= CACHE_MAX) {
		const oldest = textCache.keys().next().value;
		if (oldest !== undefined) textCache.delete(oldest);
	}
	textCache.set(key, value);
}

/** Every arm/disarm transition invalidates cached masked text. */
function setArmed(next: boolean): void {
	if (state.armed === next) return;
	state.armed = next;
	textCache.clear();
}

async function maskText(text: string, role: string, ctx: CtxLike, observed?: ObserverChange[]): Promise<string> {
	if (!state.map) throw new Error("token map unavailable");
	if (typeof text !== "string" || text.length === 0) return text;
	if (!shouldMaskRole(role)) return text;

	const armedSnapshot = state.armed;
	const scope = armedSnapshot ? "pii:gv" : "pii:off";
	const key = cacheKey(scope, role, text);
	const cached = cacheGet(key);
	if (cached !== undefined) {
		if (observed) observed.push(...cached.changes);
		return cached.masked;
	}

	noteUnmapped(text, role, ctx);

	if (!checksumModule) checksumModule = await loadSibling("src/checksums.mjs");
	const checksums = checksumModule;

	const secrets = await loadSibling("src/secrets.mjs");
	if (!secrets || typeof secrets.scanSecrets !== "function") {
		state.secretsOk = false;
		refreshStatus(ctx);
		throw new Error(`secret scanner unavailable: ${siblingError("src/secrets.mjs")}`);
	}

	const spans: FindingSpan[] = [];
	let findings: any[];
	try {
		findings = await secrets.scanSecrets(text);
	} catch (error) {
		state.secretsOk = false;
		refreshStatus(ctx);
		throw new Error(`secret scanner failed: ${truncate(errText(error), 300)}`);
	}
	if (!Array.isArray(findings)) {
		state.secretsOk = false;
		refreshStatus(ctx);
		throw new Error("secret scanner returned an invalid result");
	}
	for (const raw of findings) {
		const span = normalizeSecretFinding(raw, text);
		if (!span) continue;
		if (isMaskableConfidence(span.confidence)) spans.push(span);
		else state.lowConfidence += 1; // low confidence is counted, never masked
	}
	if (!state.secretsOk) {
		state.secretsOk = true;
		refreshStatus(ctx);
	}

	if (!checksums) {
		state.checksumsOk = false;
		refreshStatus(ctx);
		throw new Error(`checksum detector unavailable: ${siblingError("src/checksums.mjs")}`);
	}
	spans.push(...collectChecksumSpans(text, ctx));

	if (armedSnapshot) {
		let modelSpans: any[];
		try {
			modelSpans = await detectModel(text);
		} catch (error) {
			state.modelOk = false;
			refreshStatus(ctx);
			throw new Error(`pii model failed: ${truncate(errText(error), 300)}`);
		} finally {
			// /pii off may have landed while the detector chain was awaiting. The
			// in-flight request keeps its armed snapshot, but must not leave a child
			// running after it completes.
			if (!state.armed) {
				try {
					await stopSidecar();
				} catch {
					/* best effort */
				}
			}
		}
		for (const raw of modelSpans) {
			const span = normalizeModelFinding(raw, text);
			if (span) spans.push(span);
		}
		if (!state.modelOk) {
			state.modelOk = true;
			refreshStatus(ctx);
		}
	}

	const resolved = resolveSpans(spans);
	const replacements: Array<{ start: number; end: number; replacement: string }> = [];
	const changes: ObserverChange[] = [];
	for (const span of resolved) {
		const value = text.slice(span.start, span.end);
		if (!value) continue;
		const token = String(state.map.tokenFor(span.category, value) ?? "");
		if (!token) throw new Error(`tokenFor returned no token for ${span.category}`);
		replacements.push({ start: span.start, end: span.end, replacement: token });
		changes.push({ token, value });
		state.counts[span.category] = (state.counts[span.category] ?? 0) + 1;
		state.masked += 1;
	}

	const masked = replacements.length ? applyReplacements(text, replacements) : text;
	// Only a result that actually differs is a committed transformation worth observing.
	const committed = masked === text ? [] : changes;
	// Cache only complete results for the scope they were produced under; a
	// concurrent /pii on|off transition makes the snapshot stale, so rescans win.
	if (state.armed === armedSnapshot) cacheSet(key, { masked, changes: committed });
	if (observed) observed.push(...committed);
	state.lastFailure = "";
	return masked;
}

function placeholderMessages(): any[] {
	return [{ role: "user", content: [{ type: "text", text: PLACEHOLDER_TEXT }] }];
}

function failClosed(ctx: CtxLike, where: string, error: unknown): { messages: any[] } {
	textCache.clear();
	emitWithheld(where);
	state.lastFailure = `${where}: ${errText(error)}`;
	notify(
		ctx,
		`privacy-gate: ${where} failed — request withheld (whole-context placeholder). ${truncate(errText(error), 240)}`,
		"error",
	);
	refreshStatus(ctx);
	return { messages: placeholderMessages() };
}

/* ------------------------------------------------------------------ *
 * Message and tool helpers
 * ------------------------------------------------------------------ */

function textBlocksOf(message: any): TextBlockLike[] {
	if (!message) return [];
	const content = message.content;
	if (typeof content === "string") return content ? [{ index: -1, text: content }] : [];
	if (!Array.isArray(content)) return [];
	const blocks: TextBlockLike[] = [];
	for (let index = 0; index < content.length; index++) {
		const block = content[index];
		if (block && block.type === "text" && typeof block.text === "string" && block.text) {
			blocks.push({ index, text: block.text });
		}
	}
	return blocks;
}

function cloneMessage(message: any): any | null {
	if (!message || typeof message !== "object") return null;
	const copy: any = { ...message };
	if (Array.isArray(message.content)) {
		copy.content = message.content.map((block: any) => (block && typeof block === "object" ? { ...block } : block));
	}
	return copy;
}

function restoreText(text: string): string {
	if (!state.map || typeof text !== "string" || text.length === 0) return text;
	try {
		return String(state.map.restore(text));
	} catch {
		return text;
	}
}

/** Describe only the token replacements that the map actually knows about. */
function collectRestoreChanges(text: string): ObserverChange[] {
	const changes: ObserverChange[] = [];
	if (!state.map) return changes;
	try {
		for (const match of String(text).matchAll(/\[[A-Z][A-Z0-9_]*_\d+\]/g)) {
			let value = match[0];
			try {
				value = String(state.map.restore(match[0]));
			} catch {
				continue;
			}
			if (value !== match[0]) changes.push({ token: match[0], value });
		}
	} catch {
		/* observation is best effort */
	}
	return changes;
}

function restoreTextObserved(text: string): { text: string; changes: ObserverChange[] } {
	const restored = restoreText(text);
	if (restored === text) return { text: restored, changes: [] };
	return { text: restored, changes: collectRestoreChanges(text) };
}

/** Restore known tokens in every string value, mutating the object/array in place. */
function restoreInputStrings(node: any, seen = new WeakSet<object>(), observed?: ObserverChange[]): void {
	if (typeof node === "string") return;
	if (Array.isArray(node)) {
		if (seen.has(node)) return;
		seen.add(node);
		for (let i = 0; i < node.length; i++) {
			if (typeof node[i] === "string") {
				const restored = restoreTextObserved(node[i]);
				node[i] = restored.text;
				if (observed) observed.push(...restored.changes);
			} else restoreInputStrings(node[i], seen, observed);
		}
		return;
	}
	if (node && typeof node === "object") {
		if (seen.has(node)) return;
		seen.add(node);
		for (const key of Object.keys(node)) {
			if (typeof node[key] === "string") {
				const restored = restoreTextObserved(node[key]);
				node[key] = restored.text;
				if (observed) observed.push(...restored.changes);
			} else restoreInputStrings(node[key], seen, observed);
		}
	}
}

/** Flatten every string in a tool argument object for token scanning. */
function flattenStrings(value: unknown): string {
	const parts: string[] = [];
	const seen = new WeakSet<object>();
	const walk = (node: unknown) => {
		if (typeof node === "string") {
			parts.push(node);
			return;
		}
		if (Array.isArray(node)) {
			if (seen.has(node)) return;
			seen.add(node);
			for (const item of node) walk(item);
			return;
		}
		if (node && typeof node === "object") {
			if (seen.has(node)) return;
			seen.add(node);
			for (const item of Object.values(node as Record<string, unknown>)) walk(item);
		}
	};
	try {
		walk(value);
	} catch {
		return "";
	}
	return parts.join("\n");
}

/* ------------------------------------------------------------------ *
 * Commands
 * ------------------------------------------------------------------ */

async function showStatus(ctx: CtxLike): Promise<void> {
	const side = state.sidecar?.status?.();
	const lines: string[] = [];
	lines.push(`privacy-gate v${VERSION}${state.sessionId ? ` · session ${state.sessionId.slice(0, 8)}` : ""}`);
	lines.push(
		state.secretsOk
			? "secrets: always on (betterleaks, medium/high confidence only)"
			: "secrets: DEGRADED — scanner failed; requests are withheld",
	);
	lines.push(
		state.checksumsOk
			? "checksums: always on (cards, IBANs, SSNs, codice fiscale)"
			: "checksums: DEGRADED — detector failed; requests are withheld",
	);
	lines.push(
		state.armed
			? `pii: armed · gv${state.modelOk ? "" : " · DEGRADED — last inference failed"}`
			: "pii: off · deterministic scanners stay enabled",
	);
	lines.push(
		side?.running
			? `sidecar: running · pid ${side.pid ?? "?"}${side.lastWarmMs != null ? ` · warm ${side.lastWarmMs} ms` : ""}${side.lastDetectMs != null ? ` · detect ${side.lastDetectMs} ms` : ""}`
			: `sidecar: not running${side?.lastError ? ` · ${truncate(side.lastError, 160)}` : ""}`,
	);
	lines.push(`masked this session: ${fmtCount(state.masked)}${state.masked ? ` (${Object.entries(state.counts).map(([k, v]) => `${k} ${fmtCount(v)}`).join(" · ")})` : ""}`);
	lines.push(`checksum findings seen: ${fmtCount(state.checksumFindings)}`);
	lines.push(`model findings below score gate: ${fmtCount(state.modelBelowThreshold)}`);
	lines.push(`low-confidence secrets left unmasked: ${fmtCount(state.lowConfidence)}`);
	const unmapped = [...state.unmappedSeen.entries()];
	lines.push(unmapped.length === 0 ? "unmapped tokens seen: none" : `unmapped tokens seen: ${unmapped.map(([t, n]) => `${t}×${n}`).join(", ")}`);
	lines.push(`token map: ${state.mapSource}${state.mapSource === "fallback" ? " (src/map.mjs unavailable)" : ""}`);
	lines.push(`config: ${describeConfigPath()}${state.configLoaded ? "" : " (defaults)"} · threads ${state.config.ortThreads}`);
	if (state.lastFailure) lines.push(`last failure: ${truncate(state.lastFailure, 220)}`);
	refreshStatus(ctx);
	notify(ctx, lines.join("\n"), "info");
}

async function cmdOn(ctx: CtxLike): Promise<void> {
	const side = state.sidecar?.status?.();
	if (state.armed && side?.running && state.modelOk) {
		notify(ctx, "pii: already armed with gv", "info");
		return;
	}
	setArmed(true);
	state.modelOk = false;
	refreshStatus(ctx);
	try {
		const warm = await warmModel();
		state.modelOk = true;
		state.lastFailure = "";
		refreshStatus(ctx);
		const pid = state.sidecar?.status?.().pid;
		notify(
			ctx,
			`pii armed · gv · sidecar · loaded in ${Number(warm?.firstMs) || 0} ms${pid ? ` · pid ${pid}` : ""}${Number(warm?.rssMB) ? ` · ${warm.rssMB} MB RSS` : ""}`,
			"info",
		);
	} catch (error) {
		setArmed(false);
		state.modelOk = true;
		refreshStatus(ctx);
		await stopSidecar();
		notify(
			ctx,
			`pii: gv model could NOT be loaded — pii stays OFF\n  reason: ${truncate(errText(error), 400)}\n  retry: /pii on`,
			"error",
		);
	}
}

async function cmdOff(ctx: CtxLike): Promise<void> {
	const side = state.sidecar?.status?.();
	const hadProcess = Boolean(side?.running || state.sidecar?.state?.proc);
	if (!state.armed && !hadProcess) {
		notify(ctx, "pii: already off (deterministic scanners stay on)", "info");
		return;
	}
	setArmed(false);
	state.modelOk = true;
	state.lastFailure = "";
	if (side?.running) {
		try {
			await state.sidecar.request("unload", {}, { timeoutMs: 5000 });
		} catch {
			/* stop below is authoritative */
		}
	}
	await stopSidecar();
	refreshStatus(ctx);
	notify(ctx, `pii off${hadProcess ? " · sidecar stopped (RSS released)" : ""} · secrets and checksums still enabled`, "info");
}

/* ------------------------------------------------------------------ *
 * Extension factory
 * ------------------------------------------------------------------ */

export default function privacyGate(pi: ExtensionApiLike): void {
	pi.on("session_start", async (_event: any, ctx: CtxLike) => {
		try {
			await startSession(ctx, currentSessionId(ctx));
		} catch (error) {
			state.lastFailure = `session_start: ${errText(error)}`;
			refreshStatus(ctx);
			notify(ctx, `privacy-gate: session start failed — requests will be withheld (${truncate(errText(error), 200)})`, "error");
		}
	});

	pi.on("session_shutdown", async (_event: any, ctx: CtxLike) => {
		try {
			closeObserver();
			await stopSidecar();
			setArmed(false);
			state.modelOk = true;
			setStatus(ctx, undefined);
		} catch {
			/* shutdown must never throw */
		}
	});

	pi.on("context", async (event: any, ctx: CtxLike) => {
		try {
			if (!state.ready) await ensureSession(ctx);
			const messages = event?.messages;
			if (!Array.isArray(messages) || messages.length === 0) return undefined;
			if (!state.map) throw new Error("token map unavailable");

			const out: any[] = [];
			const observed = new Map<string, ObserverChange[]>();
			let changed = false;
			for (const message of messages) {
				const blocks = textBlocksOf(message);
				const role = String(message?.role ?? "");
				if (blocks.length === 0) {
					out.push(message);
					continue;
				}
				let copy: any = null;
				for (const block of blocks) {
					const blockChanges: ObserverChange[] = [];
					const masked = await maskText(block.text, role, ctx, blockChanges);
					if (masked === block.text) continue;
					if (blockChanges.length > 0) {
						const list = observed.get(role) ?? [];
						list.push(...blockChanges);
						observed.set(role, list);
					}
					if (!copy) copy = cloneMessage(message);
					if (!copy) break;
					if (block.index === -1) copy.content = masked;
					else copy.content[block.index] = { ...message.content[block.index], text: masked };
					changed = true;
				}
				out.push(copy ?? message);
			}
			if (!changed) return undefined;
			// Emit only after every block succeeded: if a later block fails, the
			// whole context is withheld and these masks never reached the provider.
			for (const [role, changes] of observed) emitMasked(`context/${role}`, changes);
			return { messages: out };
		} catch (error) {
			return failClosed(ctx, "context", error);
		}
	});

	pi.on("message_end", async (event: any, ctx: CtxLike) => {
		try {
			const message = event?.message;
			if (!message || message.role !== "assistant" || !state.map) return undefined;
			if (Array.isArray(message.content)) {
				let changed = false;
				const observed: ObserverChange[] = [];
				const content = message.content.map((block: any) => {
					if (!block || block.type !== "text" || typeof block.text !== "string") return block;
					const restored = restoreTextObserved(block.text);
					if (restored.text === block.text) return block;
					changed = true;
					observed.push(...restored.changes);
					return { ...block, text: restored.text };
				});
				if (!changed) return undefined;
				if (observed.length > 0) emitRestored("message_end/assistant", observed);
				return { message: { ...message, role: message.role, content } };
			}
			if (typeof message.content === "string") {
				const restored = restoreTextObserved(message.content);
				if (restored.text === message.content) return undefined;
				if (restored.changes.length > 0) emitRestored("message_end/assistant", restored.changes);
				return { message: { ...message, role: message.role, content: restored.text } };
			}
			return undefined;
		} catch {
			return undefined;
		}
	});

	pi.on("tool_call", async (event: any, ctx: CtxLike) => {
		try {
			const input = event?.input;
			const toolName = String(event?.toolName ?? "");
			const observed: ObserverChange[] = [];
			if (typeof input === "string") {
				const restored = restoreTextObserved(input);
				event.input = restored.text;
				observed.push(...restored.changes);
			} else restoreInputStrings(input, new WeakSet<object>(), observed);
			if (observed.length > 0) emitRestored(`tool_call/${toolName}`, observed);

			const flattened = flattenStrings(event?.input);
			if (!flattened) return undefined;
			const tokens = findTokens(flattened);
			if (tokens.length === 0) return undefined;
			const unmapped = unmappedTokens(tokens, flattened, ctx);
			if (unmapped.length === 0) return undefined;
			for (const token of unmapped) state.unmappedSeen.set(token, (state.unmappedSeen.get(token) ?? 0) + 1);

			if (!LOCAL_ACTION_TOOL_NAMES.has(toolName)) return undefined;
			notifyOnce(
				"tool:blocked",
				ctx,
				`privacy-gate: blocked ${toolName} — unresolved token(s) ${unmapped.slice(0, 3).join(", ")}`,
				"error",
			);
			emitBlocked(`tool_call/${toolName}`);
			return { block: true, reason: UNMAPPED_TOKEN_REASON };
		} catch (error) {
			notify(ctx, `privacy-gate: tool_call inspection failed — ${truncate(errText(error), 180)}`, "error");
			return undefined;
		}
	});

	pi.registerCommand("pii", {
		description: "Privacy gate: /pii (status), /pii on, /pii off — secrets+checksums always on, gv PII opt-in",
		getArgumentCompletions(prefix: string) {
			try {
				const head = String(prefix ?? "").trim().split(/\s+/)[0] ?? "";
				return ["on", "off"].filter((value) => value.startsWith(head)).map((value) => ({ value, label: value }));
			} catch {
				return null;
			}
		},
		handler: async (args: string, ctx: CtxLike) => {
			const argv = String(args ?? "").trim().split(/\s+/).filter(Boolean);
			const sub = (argv[0] ?? "").toLowerCase();
			try {
				if (!state.ready) await ensureSession(ctx);
				refreshConfig(ctx);
				if (argv.length > 1) {
					notify(ctx, "pii: usage /pii [on|off]", "warning");
					return;
				}
				switch (sub) {
					case "":
					case "status":
						await showStatus(ctx);
						return;
					case "on":
						await cmdOn(ctx);
						return;
					case "off":
						await cmdOff(ctx);
						return;
					default:
						notify(ctx, `pii: unknown subcommand "${sub}" — usage /pii [on|off]`, "warning");
				}
			} catch (error) {
				state.lastFailure = `pii ${sub || "status"}: ${errText(error)}`;
				notify(ctx, `privacy-gate: /pii ${sub || "status"} failed — ${truncate(errText(error), 240)}`, "error");
			}
		},
	});
}
