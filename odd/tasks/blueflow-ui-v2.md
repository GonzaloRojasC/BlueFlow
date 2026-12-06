# BlueFlow UI v2 — dashboard window, read-only chat, thinking bubbles, report viewer, model selector

Objective: extend the live UI of `blueflow-foundation` (L40–L59) with a SOC-style dashboard window, a read-only chat, per-agent thinking bubbles, a report viewer and a model selector, all with iOS-like GSAP springs.
Branch: `feat/blueflow-foundation` · Delivery strategy: `ask-on-risk` (no push without the user's OK) · Test runners: pytest (backend, `UV_PROJECT_ENVIRONMENT="$HOME/.venvs/blueflow-backend"`), Vitest (frontend). No LLM call in any test.

## Specs

User bullets, verbatim (Spanish):

- **S1** — Dashboard: "Agregar otra vista como de dashboard, capaz mostrando otro diagrama de las maquinas, ips, protocols, etc e indicadores variados de las herramientas que estamos usando, tipo wazuh o un estilo crowdstrike. Esta vista se veria tipo como otra ventana."
- **S2** — Chat: "Otra idea es la de un chatbot [...] pueda estar desde el inicio disponible el chat, tipo que pueda resolver dudas de la aplicacion, el estado en que estamos, que resultados vamos y asi. Y que cuando salga la fase de aprobacion humana al darle click se referencie en el chat y que explique."
- **S3** — Thinking bubble: "En la vista de grafos [...] cuando esta justo pensando un agente me gustaria el detalle visual estilo globo de pensamiento donde se vea brevemente una linea entrecortada con ... al final [...] Cuando le de click se vea todo lo que pensó."
- **S4** — Motion and formatting: "las animaciones de abrir nuevas ventana (dashboard) y el chat debe ser con animacion fluida estilo ios. Tambien que el texto del chatbot que te responda debe estar formateado."
- **S5** — Reports: "en el dashboard poder ver la lista de reportes y poder darle click y leerlos ya todo formateado en una pestaña que se abra estilo nota de notion (ventana pequeña que no abarque todo sea centrada al medio o un lateral)"
- **S6** — Model selector: "un selector de modelos (haiku, sonnet, opus) tanto en el chat como en los agentes"

Order (smallest first): T1 model selector, T2 report viewer, T3 read-only chat, T4 thinking bubble, T5 dashboard window.

Hard rules (decided by the user earlier):

- **S7** — Model selector: closed allowlist {haiku, sonnet, opus}; default haiku (`cli.DEFAULT_MODEL`); the WebSocket "run" message gets an optional "model" validated server-side; the UI warns about cost for opus. The chat has its own selector, same allowlist.
- **S8** — Report viewer: backend lists and reads only files under runs/evidence and runs/eval (evidence.json, notification.md, lessons.json, eval-*.md/json); reject any path outside those roots (no "..", no absolute paths, resolve and compare), size-capped; read-only.
- **S9** — Chat: READ-ONLY. It explains state, results and the pending approval; it never approves, denies, runs or reverts anything (approval stays the button). It gets run state and events as UNTRUSTED data inside clear delimiters, exactly like the phase agents (alert text is attacker-controlled). No tools that act; bounded context and answer length. Clicking an approval request opens the chat with that request referenced and explained.
- **S10** — Every model-written or log-derived text rendered in the UI (chat markdown, reports, thinking text) is rendered as safe markdown with raw HTML disabled; keep the existing test that hostile "<img onerror>" text stays text, and add one per new surface.
- **S11** — Thinking bubble: show what the SDK actually emits (latest agent_text / tool call), truncated with "..." while the agent is active; click opens the full sequence. Do not fake reasoning; do not enable extended thinking.
- **S12** — Never call the LLM in tests (script/fake the runner and the chat model). At most one short live check at the end with haiku, and tell the user the cost.
- **S13** — Dashboard: open as a second window/panel over the current one. Inspired by SOC consoles but no copied branding, logos or layouts of real products (no CrowdStrike/Wazuh look-alikes). Show lab hosts (attacker 172.30.0.2, victim 172.30.0.10, gateway 172.30.0.1, wazuh manager), protocols/ports seen, alert counts by rule/level/source, vulnerabilities (EPSS/KEV), active containments with expiry, run cost.
- **S14** — Animations: iOS-like springs (GSAP) for opening/closing the dashboard, chat and report sheet; respect prefers-reduced-motion. Keep the current light glass style and logo; GSAP never animates React Flow node positions.

Checks before each commit: backend `uv run pytest -q`; frontend `npm test`, `npx tsc -b`, `npx oxlint`, `npm run build`. One Conventional Commit per task, no AI attribution lines, never push without asking.

## Tasks

| ID | Task | Specs | Route | Status | Commit |
|----|------|-------|-------|--------|--------|
| T1 | Model selector | S6, S7 | inline | done | see L3 |
| T1.1 | Backend: `blueflow.models` allowlist; `run` message accepts an optional `model`; `run_requested` event; the model reaches the phase runner | S7 | inline | done | see L3 |
| T1.2 | UI: model select in the run controls (default haiku), opus cost warning, the `run` message carries the model | S6, S7 | inline | done | see L3 |
| T2 | Report viewer | S5, S8, S10, S14 | inline | done | see L4 |
| T2.1 | Backend: `ReportStore` (list and read under the two roots only, path guard, size cap) and `reports`/`report` WebSocket messages | S8 | inline | done | see L4 |
| T2.2 | UI: safe markdown renderer (no raw HTML, no unsafe links), spring `Sheet`, report list card and Notion-style report sheet | S5, S10, S14 | inline | done | see L4 |
| T3 | Read-only chat | S2, S4, S6, S7, S9, S10, S14 | inline | pending | |
| T3.1 | Backend: `ChatAgent` (no tools, deny-all hook, dontAsk, bounded), context digest with untrusted delimiters, `chat` message, `chat_question`/`chat_answer` events | S9 | inline | pending | |
| T3.2 | UI: chat panel (spring), model selector, formatted answers, approval card opens the chat with the request referenced | S2, S4, S6, S10, S14 | inline | pending | |
| T4 | Thinking bubble | S3, S10, S11, S14 | inline | pending | |
| T5 | Dashboard window | S1, S5, S13, S14 | inline | pending | |
| T5.1 | Backend: `build_dashboard` (hosts, protocols/ports, alerts by rule/level/source, vulnerabilities EPSS/KEV, containments with expiry, run cost) and a `dashboard` message | S1, S13 | inline | pending | |
| T5.2 | UI: dashboard window (spring), network diagram, indicators, reports list moved in | S1, S5, S13, S14 | inline | pending | |
| T6 | Live check with haiku (chat), README, close | S12 | inline | pending | |

Risk lines (set before the code, confirmed at each close):

- T1: item 2 (closed allowlist validated on the control channel); the field is optional and absent keeps the old behavior.
- T2: item 2 (a new file-reading endpoint: path guard).
- T3: item 2 (an LLM fed untrusted log data that must stay unable to act).
- T4: none (UI only; renders events already emitted).
- T5: item 2 adjacent (a new read-only endpoint over alerts, vulnerabilities and containments).

## Log

- **L1** (2026-12-06, user, verbatim request, Spanish):
  "- Agregar otra vista como de dashboard, capaz mostrando otro diagrama de las maquinas, ips, protocols, etc e indicadores variados de las herramientas que estamos usando, tipo wazuh o un estilo crowdstrike. Esta vista se veria tipo como otra ventana.
  - Otra idea es la de un chatbot [...] pueda estar desde el inicio disponible el chat, tipo que pueda resolver dudas de la aplicacion, el estado en que estamos, que resultados vamos y asi. Y que cuando salga la fase de aprobacion humana al darle click se referencie en el chat y que explique.
  - En la vista de grafos [...] cuando esta justo pensando un agente me gustaria el detalle visual estilo globo de pensamiento donde se vea brevemente una linea entrecortada con ... al final [...] Cuando le de click se vea todo lo que pensó.
  - las animaciones de abrir nuevas ventana (dashboard) y el chat debe ser con animacion fluida estilo ios. Tambien que el texto del chatbot que te responda debe estar formateado.
  - en el dashboard poder ver la lista de reportes y poder darle click y leerlos ya todo formateado en una pestaña que se abra estilo nota de notion (ventana pequeña que no abarque todo sea centrada al medio o un lateral)
  - un selector de modelos (haiku, sonnet, opus) tanto en el chat como en los agentes"
  Order: T1 model selector, T2 report viewer, T3 read-only chat, T4 thinking bubble, T5 dashboard window. Hard rules 1–8 are S7–S14 above.
- **L2** (2026-12-06, design, before the first write). Baseline: backend 456 passed, frontend 36 passed, `tsc -b` and `oxlint` clean, clean tree at ea6d315. Decisions:
  (a) One WebSocket carries everything; the client messages stay small and strict (`run`+`model`, `reports`, `report`, `chat`, `dashboard`), each answered to the asking connection or through the bus.
  (b) Chat questions and answers are bus events (`chat_question`, `chat_answer`): they reach the audit log (R6) and the snapshot, so a reload rebuilds the conversation; the UI keeps them out of the event log. The chat runs as a background task, so a slow answer never blocks an approval click on the same socket. Event strings are capped at 2000 chars, so the answer cap is 1900.
  (c) The chat model never sees approval request ids: the UI sends the id, the server looks the request up and puts only its action, incident and reasons in the prompt. The chat module imports nothing from the response gate, approver or containment, and a test pins that an answer saying "approve" leaves the pending request pending.
  (d) Markdown: a small in-house renderer that builds React elements (no `dangerouslySetInnerHTML`, no new dependency; a markdown library would pull dozens of packages into a security-sensitive rendering path). Links render only for http(s); everything else stays text.
  (e) Motion: one `motion.ts` with spring helpers (GSAP `back.out`/`expo.out`), reduced motion or no `matchMedia` means no animation, which also keeps tests deterministic.
  (f) The Wazuh manager has no fixed IP in the compose file (foundation L30 A6), so the dashboard shows it by name without inventing an address.
  (g) No independent verifier or RDD review is launched: the session rules forbid spawning agents unless asked, and RDD needs the user's consent per candidate. Each task closes with its own RED/GREEN evidence and hostile-input probes; the final report says so.
- **L3** (2026-12-06, T1). RED first: `tests/test_models.py` (collection error, `blueflow.models` missing) and 5 failing UI tests. GREEN: `blueflow.models` (`ModelName` literal, `ALLOWED_MODELS`, `DEFAULT_MODEL`, `validate_model`); the `run` message takes an optional `model` validated by the same literal (strict: case, whitespace, fullwidth letters, non-strings and `null`-less junk all refused, 11 hostile values plus non-strings tested); `RunFn` is now `(since_minutes, model)` and `cli.make_run` builds one `PhaseRunner` per run for the requested model or the service default (`--model`, haiku); `PhaseRunner.model` is public and the orchestrator adds `model` to `run_started` only when its runner has one, so older event shapes are unchanged. UI: closed `ModelSelect` (haiku default), `ModelNote` warns only for opus (cites the measured sonnet 6–8x haiku, L59), the `run` message carries the model, the last-run summary names the model. The three `RunFn` fakes in `test_service.py` and the run-message test in `App.test.tsx` changed with the new signature. Backend 498 passed, frontend 40 passed, `tsc -b`, `oxlint` and `vite build` clean. Risk: item 2 (allowlist on the control channel), checked by hostile-value tests; no existing message loses behavior.
- **L4** (2026-12-06, T2). Test files written before the code (collection errors: `blueflow.reports`, `./Markdown`, `./Sheet` missing; 13 failing App tests for the report list and sheet). Backend `ReportStore` (`blueflow.reports`): the path must match a closed pattern (`evidence/<run>/<incident>/{evidence.json,notification.md,lessons.json}` or `eval/eval-<stamp>-<arm>.{md,json}`; ASCII, no dots in folder names, no `..`, no separators but `/`, `fullmatch` so a trailing newline fails), then the file is resolved and must still lie under its root, then it is read with a 256 KiB cap (`truncated` flag, invalid UTF-8 replaced). 43 hostile spellings are refused (traversal, absolute and drive paths, UNC, backslashes, NUL, newline, spaces, wrong case, other files in the same folders such as `.sha256`, `manifest.jsonl`, `audit.jsonl`, `desktop.ini`), non-text paths are refused, listing never shows a file that leaves the root. Mutation check: removing the resolve-and-compare line fails the escape test (a directory junction pointing outside the root, because this Windows account cannot create symlinks; the file-symlink test is skipped here). WebSocket: `{"type":"reports"}` and `{"type":"report","path"}` (strict, path max 300 chars), answers `reports`, `report` or `report_error` (with the path, never content); file reads run in a thread; `blueflow serve --eval-dir` (default `runs/eval`). UI: in-house safe markdown (`src/markdown`): HTML is never interpreted, images never render (a model could point one at an attacker's URL), links only for credential-free http(s) (javascript:, data:, relative, protocol-relative, tab/newline tricks all refused), oversized blocks stay plain text, quote depth capped, unmatched markers looked up once; mutation check on the protocol guard fails 7 tests. `Sheet` (modal, Escape, outside click, Tab trap, focus given back) and `motion.ts` (GSAP `back.out(1.25)` in 0.55 s, `power2.in` out in 0.22 s, nothing animates under reduced motion or without `matchMedia`; tests pin the springs, the reduced path and the exit-then-unmount order). Report list card plus a Notion-like side note (formatted markdown, indented JSON, cut notice, error state, late answers for another report ignored); the list is requested on connect and again after `evidence_recorded`. Existing App tests now look only at the messages they assert (`sentOf`), because connecting also sends `reports`. Backend 569 passed (1 skipped), frontend 114 passed, `tsc -b`, `oxlint`, `vite build` clean. Not yet looked at in a browser (done once at the end against a demo server). Risk: item 2 (file-reading endpoint), checked by the 43 hostile paths and the two mutation checks.
