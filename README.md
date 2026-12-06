# BlueFlow

Defensive multi-agent incident response built on the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview).

BlueFlow links vulnerability exposure and event detection to a guarded response chain. A hybrid orchestrator fixes the incident-response phases and their gates in code, while the language model chooses which tools to use inside each phase. The LLM proposes; a deterministic policy and a human decide.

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
uv run blueflow run --since 30 --model haiku

# Live service for the UI: WebSocket on ws://127.0.0.1:8765, JSONL audit log in runs/audit.jsonl.
# Listens on loopback only and accepts browser connections from the Vite dev server origin.
# Approvals come from the UI and time out to "no" after --approval-timeout seconds (default 300).
# Containments are reverted when the service stops (--on-exit revert, the default).
uv run blueflow serve --model haiku
```

Then start the UI (`npm run dev` in `frontend/`) and open http://localhost:5173.

## Safety principles

- Tools start read-only; every tool an agent may call is on an explicit allowlist.
- Destructive actions require human approval and expire or can be reverted.
- Every agent decision and tool call is logged.
- Logs and alerts are untrusted input: content inside them is never treated as an instruction.
