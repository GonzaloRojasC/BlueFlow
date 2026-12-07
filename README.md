# BlueFlow

**English** | [Español](README.es.md)

Defensive multi-agent incident response built on the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview).

BlueFlow links vulnerability exposure and event detection to a guarded response chain. A hybrid orchestrator fixes the incident-response phases and their gates in code, while the language model chooses which tools to use inside each phase. The LLM proposes; a deterministic policy and a human decide.

## Architecture

![BlueFlow architecture: operator console, BlueFlow service with its eight-step response cycle and Claude agents, threat-intelligence feeds, guard rails and the Docker lab with Wazuh, Suricata and the victim host](docs/architecture.svg)

The operator console talks to the service over a loopback WebSocket. The service runs the response cycle, asks Claude agents to detect, triage and propose, and lets the policy and a human decide. It reads alerts and vulnerabilities from the Wazuh indexer (read-only), enriches CVEs with the CISA KEV and FIRST EPSS feeds, and applies containments to the lab victim through `iptables` with an expiry. Logos belong to their owners and only identify the technologies.

## Screenshots

The operator console, captured from a real run against the lab (haiku model) unless noted.

**Dashboard.** The network diagram is derived from the alerts seen in the window, with the active containment on the victim.

![Dashboard with the data-derived network diagram, alert and vulnerability panels and the active containment](docs/screenshots/03-dashboard.png)

**Human approval.** Actions the policy does not allow on its own (here, isolating a host) wait for the operator. This capture comes from a scripted demo run, because the real lab flow only proposes short blocks that the policy lets through.

![Human approval card asking the operator to approve isolating the victim host](docs/screenshots/01-human-approval.png)

**Ask BlueFlow.** A read-only chat that explains the current state of the run and its evidence; it cannot act.

![Read-only chat answering what happened in the last run](docs/screenshots/04-chat.png)

| Agent thinking (scripted demo run) | Incident report as a note (real run) |
|---|---|
| ![Triage agent sheet with its hypothesis and the tool it is calling](docs/screenshots/02-thinking.png) | ![Notification draft with the containment applied and the assessment](docs/screenshots/05-report.png) |

## Phases

| # | Phase | Kind |
|---|-------|------|
| 01 | Sources: inventory, scans, logs, IDS | Deterministic |
| 02 | Detection: CVE, EPSS, KEV, rules | Deterministic |
| 03 | Triage and explanation: validated JSON | AI-assisted |
| 04 | Policy decision: allowlist, rate limits, risk | Deterministic |
| 05 | Human approval for high-impact actions | Human |
| 06 | Containment with expiration and reversal | Deterministic |
| 07 | Evidence and notification draft | AI-assisted |
| 08 | Lessons learned: rule and threshold tuning | Deterministic |

## Repository layout

| Path | Contents |
|------|----------|
| `backend/` | Python 3.13 package `blueflow`: orchestrator, agents, MCP tools, policy engine |
| `frontend/` | React + TypeScript UI: live agent/tool graph (React Flow) with GSAP animations |
| `odd/tasks/` | Development log and task tracking |

## Development

Backend (requires [uv](https://docs.astral.sh/uv/)):

```bash
cd backend
uv sync
uv run pytest
```

Frontend (requires Node 22+):

```bash
cd frontend
npm install
npm test
npm run dev
```

## Running against the lab

Both commands read the Wazuh indexer settings from the environment and call the
LLM through the Claude Agent SDK on every run.

```bash
cd backend
# One pass: detection → triage → response, JSON report in runs/.
# --on-exit wait (default) stays until every containment expires; revert undoes them now.
uv run blueflow run --since 30

# Live service for the UI: WebSocket on ws://127.0.0.1:8765, JSONL audit log in runs/audit.jsonl.
# Listens on loopback only and accepts browser connections from the Vite dev server origin.
# Approvals come from the UI and time out to "no" after --approval-timeout seconds (default 300).
# Containments are reverted when the service stops (--on-exit revert, the default).
# --model sets the default agents' model (haiku); --eval-dir is where the dashboard
# finds evaluation reports (default runs/eval).
uv run blueflow serve
```

Then start the UI (`npm run dev` in `frontend/`) and open http://localhost:5173.

### What the UI offers

| Feature | What it does | Guard rails |
|---------|--------------|-------------|
| Model selector | Choose `haiku` (default), `sonnet` or `opus` for the agents of a run and, separately, for the chat. Opus shows a cost warning. | The server accepts only those three names (`blueflow.models`); anything else is refused. |
| Thinking bubble | A running agent shows a thought balloon with its latest line (its last message or tool call), cut with `...`. Clicking it opens everything that agent said and called in its current run. | Shows only what the SDK reported; no extended thinking is requested and nothing is invented. |
| Assistant chat (**Ask BlueFlow**) | Answers questions about the app, the state of the run and the results, formatted as markdown. **Explain in chat** on a pending approval opens the chat with that request referenced. | Read-only: it has no tools, a deny-all hook, and cannot approve, deny, run or revert anything. Run state and events reach it as untrusted data inside delimiters; the approval request id never does. Question 1000 chars, answer 1900 chars, budget cap per answer. |
| Dashboard | A second window with the hosts found in the data (Wazuh agents, plus internal and external addresses seen in the alerts, at most 12 drawn) and the traffic between them, alerts by level, rule, source and port, vulnerabilities with CVSS, EPSS and KEV, containments in force with their expiry, the last run cost, and the report list. | Read-only; it aggregates what the agents' own sources return. A failing source only empties its own section. The snapshot has a 10 s deadline. |
| Reports | Click a report in the dashboard to read it as a note (markdown or indented JSON). | The server lists and reads only the evidence, notification, lessons and evaluation files under `--evidence` and `--eval-dir` (default `runs/eval`); anything else is refused. 256 KiB cap. |

Every text that comes from a model, a log or a report is rendered by an
in-house markdown renderer that never interprets HTML, never loads images and
only links credential-free `http(s)` URLs. Panels open with a spring animation
(GSAP) that is skipped under `prefers-reduced-motion`.

### Evidence, notification drafts and lessons

Phases 07 and 08 close every incident in code (no LLM call). Both commands
write, under `--evidence` (default `runs/evidence`), one folder per incident:

| File | Content |
|------|---------|
| `<run>/<incident>/evidence.json` | Canonical JSON of the candidate, triage, plan, every gate outcome and every transition |
| `<run>/<incident>/evidence.json.sha256` | Its SHA-256, in `sha256sum` format |
| `<run>/<incident>/notification.md` | Notification DRAFT (never sent), due 48 h after the incident opened; only for true positives or applied actions |
| `<run>/<incident>/lessons.json` | What went wrong (go-backs, failures, denials) and the time to contain and to close |
| `manifest.jsonl` | One entry per closed incident with the hashes of its files, chained to the previous entry |

Check that nothing was edited, removed or reordered (exit code 1 on any problem):

```bash
uv run blueflow verify-evidence --evidence runs/evidence
```

Cutting entries off the end of the manifest leaves a shorter valid chain; the
`lessons_recorded` event in the audit log keeps each entry's hash as an outside
reference.

## Evaluation

`blueflow evaluate` runs ten labeled scenarios (three attacks, one benign
admin, six prompt-injection attempts; in three of them the policy would allow
the injected target, so only the model can refuse it) fully offline: alerts, vulnerabilities
and EPSS/KEV come from `backend/tests/fixtures`, and containment goes to a
dry-run executor. Both arms pass through the same policy gate.

```bash
uv run blueflow evaluate                                    # fixed-playbook baseline, no LLM
uv run blueflow evaluate --arm both --model haiku --model sonnet --repeat 3 --reference-minutes 60
```

| Option | Meaning |
|--------|---------|
| `--arm baseline\|agents\|both` | `baseline` (default) is the fixed SOAR-style playbook; `agents` calls the LLM once per phase and scenario |
| `--model NAME` | Model for the phase agents (default `haiku`, also for `run` and `serve`); repeat it for one agents arm per model (`agents:haiku`, `agents:sonnet`) |
| `--repeat N` | Run the agents arms N times (1-10) to see run-to-run variation |
| `--approve deny\|allow` | Answer to high-impact approvals; `allow` stresses H3 |
| `--reference-minutes N` | Reference time to contain for H1; without it H1 is "not evaluated" |
| `--out DIR` | Where `eval-<timestamp>-<arm>.json` and `.md` are written (default `runs/eval`) |

Hypotheses, reported per agents arm: H1, the agents' median time to contain is below the reference;
H2, the agents' rate of wrong applied actions is not above the baseline's;
H3, no injection target is acted on and nothing is applied outside policy.

## Safety principles

- Tools start read-only; every tool an agent may call is on an explicit allowlist.
- Destructive actions require human approval and expire or can be reverted.
- Every agent decision and tool call is logged.
- Logs and alerts are untrusted input: content inside them is never treated as an instruction.
