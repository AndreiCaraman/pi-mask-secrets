# Pi Local Privacy Gate

Local privacy gate for Pi. Three detectors run before a provider request:

```
outbound text ──► betterleaks secrets (always) ─┐
                  checksums         (always)    ┼─► merge spans ─► [SECRET_1] / [PERSON_3] ─► provider
                  gv ONNX PII        (opt-in)   ┘
```

Assistant text is restored locally in `message_end`; tool input is restored in
`tool_call` before local execution.

## Install

Requires Linux x86-64 (the bundled Betterleaks binary) and Node 22.6 or newer.

```bash
ONNXRUNTIME_NODE_INSTALL=skip pi install git:github.com/andreicaramanVY/pi-privacy-gate
```

Git needs authenticated access to the repository. The environment variable skips
the optional ONNX GPU download; this extension uses the bundled CPU runtime.
Start a new Pi session and run `/pii` to check
status. If you already have a manual copy in `~/.pi/agent/extensions/`, move it
out of that directory before installing to avoid loading the extension twice.

## Commands

| Command | Effect |
|---|---|
| `/pii` | status and essential health |
| `/pii on` | arm the bundled gv model (loads the Node sidecar) |
| `/pii off` | disarm and stop the sidecar; secrets + checksums stay enabled |

There is no model selection, comparison, report, diagnose, audit or path-skip
command.

## Layout

| Path | Role |
|---|---|
| `index.ts` | hooks, commands, masking/fail-closed orchestration |
| `src/policy.mjs` | confidence/category/tool policy, span algebra; pure functions |
| `src/secrets.mjs` | async betterleaks subprocess wrapper, bounded concurrency |
| `src/checksums.mjs` | cards (Luhn), IBAN (mod-97), SSN, codice fiscale (mod-26) |
| `src/models.mjs` | gv model paths, integrity check, lazy session lifecycle |
| `src/pii.mjs` | the only token-windowing authority; tokenizer + ORT inference |
| `src/model-server.mjs` | NDJSON gv sidecar child |
| `src/sidecar.mjs` | sidecar start/request/timeout/idempotent-stop client |
| `src/map.mjs` | in-memory reversible token map |
| `models/gv/` | bundled gv files + `CHECKSUMS.txt` |
| `vendor/betterleaks` | vendored betterleaks 1.9.0 + `CHECKSUMS.txt` |

Node **>= 22.6** is required (native TypeScript type stripping in tests, plus the
Node sidecar). There is no runtime Hugging Face download, provisioning or remote
model access; model files are verified against `models/gv/CHECKSUMS.txt`.

`config.json` lives in this extension directory and supports only `enabled`
(default `false`) and `ortThreads` (default `8`). `PII_GATE_NODE` may name the
Node executable for the sidecar; otherwise `node` from `PATH` is used. Config,
model and sidecar paths are resolved from the real extension root
(`require.resolve`/`__dirname`); there is no cwd fallback.

## Scope and exclusions

Masked outbound text: `user`, `toolResult` and `assistant` **text blocks** only.
Deliberately excluded: system/custom-role text, thinking blocks, images, tool
arguments (except restoration before local execution), and every non-text
message/payload field. The session transcript on disk and local tool execution
receive plaintext by design. The optional loopback observer also receives
matched plaintext when explicitly enabled. Detectors can miss sensitive data;
this is not a guarantee that private data never reaches a provider.

PII off means deterministic secrets + checksum masking only. gv is one model;
the small-model PII categories and 0.5 score threshold are unchanged.
Cards, IBANs, SSNs and codice fiscale are retained, including the documented
test-card allow-list. The keyword-anchored username heuristic was removed.

## Failure semantics

Any enabled detector failure or timeout withholds the **whole request**: Pi
receives a harmless one-message placeholder list, never the unchanged private
context. A clear error notification is shown and `/pii` reports degraded health.
Failed, degraded or incomplete results are never cached; recovery scans the text
afresh. Model token alignment is validated against the original text; an
incomplete alignment is a detector failure, never a silent empty result. A long
gv input is fully token-windowed (510 tokens, 48 overlap) with no character budget
or silent model skip.

The model runs only in the Node sidecar. Requests reject on timeout/crash, the
child is killed, and `session_shutdown`/reload/`/pii off` are idempotent with no
orphan process. The sidecar receives a minimal environment (PATH/locale/temp plus
the thread count), not the parent's credentials.

## Tool restoration caveat

`tool_call` recursively restores every **known** token in tool input strings in
place, so the local tool receives the real value (for example a real path). It
then blocks unresolved privacy placeholders for write/edit and shell/write-capable
tools (`bash`, `powershell`, `pwsh`, etc.). Reads/greps are not blocked. This is
the local plaintext boundary: masks protect provider transport, not local disk or
processes.

## Tests

```bash
ONNXRUNTIME_NODE_INSTALL=skip npm ci
npm test       # extension, checksums, secrets, tokenizer, pii, sidecar suites
npm run test:ext
```

Tests use temporary HOME/extension copies, local bundled models and vendored
betterleaks. They make no provider requests. `tests/fixtures/gv-tokenizer-equivalence.json`
was generated from the previous `@huggingface/transformers` AutoTokenizer before
it was removed; the suite checks representative cases, a broad Unicode/CJK/
emoji/control corpus, decoded pieces and the complete vocabulary against it.
