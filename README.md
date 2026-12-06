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

## Safety principles

- Tools start read-only; every tool an agent may call is on an explicit allowlist.
- Destructive actions require human approval and expire or can be reverted.
- Every agent decision and tool call is logged.
- Logs and alerts are untrusted input: content inside them is never treated as an instruction.
