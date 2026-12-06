"""``blueflow run``: one orchestrated pass over the lab (T5.5).

Wires the live sources (Wazuh indexer, EPSS/KEV), the read-only MCP servers,
the phase runner, the response gate with the lab policy, a startup reconcile
and the expiry scheduler, then runs the orchestrator once and writes the run
report as JSON. Each run calls the LLM through the Claude Agent SDK.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from blueflow.orchestrator.orchestrator import Orchestrator, RunReport
from blueflow.response import (
    ApprovalDecision,
    ApprovalRequest,
    CallbackApprover,
    ContainmentManager,
    ContainmentScheduler,
    DenyAllApprover,
    PolicyConfig,
    PolicyEngine,
    ResponseGate,
)


EXIT_POLL_SECONDS = 30.0


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="blueflow", description="BlueFlow defensive multi-agent response")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run one orchestrated pass over the lab")
    run.add_argument("--since", type=int, default=30, help="alert window in minutes (default 30)")
    run.add_argument("--model", default=None, help="model for every phase agent (default: CLI default)")
    run.add_argument(
        "--approve",
        choices=("deny", "ask"),
        default="deny",
        help="deny: no human connected (default); ask: prompt on this terminal",
    )
    run.add_argument(
        "--on-exit",
        choices=("wait", "revert"),
        default="wait",
        help="wait: stay until every containment expires and is undone (default); revert: undo them now",
    )
    run.add_argument("--out", type=Path, default=Path("runs"), help="directory for the JSON run report")
    args = parser.parse_args(argv)
    if args.since < 1:
        parser.error("--since must be at least 1")
    return args


def _outcome(outcome: Any) -> dict[str, Any]:
    return {
        "action": outcome.action.model_dump(),
        "verdict": outcome.decision.verdict,
        "reasons": list(outcome.decision.reasons),
        "final_verdict": outcome.final_decision.verdict if outcome.final_decision else None,
        "approval": None
        if outcome.approval is None
        else {"approved": outcome.approval.approved, "approver": outcome.approval.approver, "reason": outcome.approval.reason},
        "executed": outcome.executed,
        "containment": None
        if outcome.containment is None
        else {"id": outcome.containment.id, "expires_at": outcome.containment.expires_at.isoformat()},
        "error": outcome.error,
    }


def report_to_dict(report: RunReport) -> dict[str, Any]:
    """JSON-ready run report: phases with reasons, agent usage, gate outcomes (R6)."""
    return {
        "started_at": report.started_at.isoformat(),
        "error": report.error,
        "total_cost_usd": report.total_cost_usd,
        "runs": [
            {"phase": r.phase, "ok": r.ok, "error": r.error, "turns": r.turns, "cost_usd": r.cost_usd, "denials": r.denials}
            for r in report.runs
        ],
        "incidents": [
            {
                "id": inc.id,
                "phase": inc.phase.value,
                "candidate": inc.candidate.model_dump(),
                "triage": inc.triage.model_dump() if inc.triage else None,
                "plan": inc.plan.model_dump() if inc.plan else None,
                "outcomes": [_outcome(o) for o in inc.outcomes],
                "history": [t.as_dict() for t in inc.history],
            }
            for inc in report.incidents
        ],
    }


async def _ask_on_terminal(request: ApprovalRequest) -> ApprovalDecision:
    action = request.decision.action
    prompt = (
        f"\n[approval] {request.incident}\n  {action.action} {action.target} for {action.ttl_minutes} min"
        f"\n  why: {action.justification}\n  policy: {'; '.join(request.decision.reasons)}\nApprove? [y/N] "
    )
    answer = (await asyncio.to_thread(input, prompt)).strip().lower()
    return ApprovalDecision(
        approved=answer == "y", approver="terminal", reason=f"answered {answer or 'nothing'}", decided_at=datetime.now(UTC)
    )


async def finish(manager: Any, mode: str, poll_seconds: float = 30.0) -> None:
    """Never leave containments behind a one-shot run: undo them now, or wait for expiry."""
    if mode == "revert":
        await manager.revert_all("blueflow run exited")
        return
    while manager.active():
        await asyncio.sleep(poll_seconds)


async def run_once(args: argparse.Namespace) -> dict[str, Any]:
    # Imported here so `--help` and the tests do not need the SDK transport or the lab.
    from blueflow.enrichment import CveEnricher
    from blueflow.orchestrator.runner import PhaseRunner
    from blueflow.sources import IndexerAlertSource, IndexerSettings, IndexerVulnerabilitySource
    from blueflow.tools.detection import build_detection_server
    from blueflow.tools.exposure import build_exposure_server

    settings = IndexerSettings.from_env()
    servers = {
        "detection": build_detection_server(IndexerAlertSource(settings)),
        "exposure": build_exposure_server(IndexerVulnerabilitySource(settings), CveEnricher()),
    }
    config = PolicyConfig.lab()
    containment = ContainmentManager(config)
    reconciled = await containment.reconcile()
    approver = CallbackApprover(_ask_on_terminal) if args.approve == "ask" else DenyAllApprover()
    gate = ResponseGate(PolicyEngine(config), approver, containment)
    scheduler = ContainmentScheduler(containment)
    scheduler.start()
    try:
        report = await Orchestrator(PhaseRunner(servers, model=args.model), gate).handle(since_minutes=args.since)
        applied = [
            {"id": c.id, "action": c.action.action, "target": c.action.target, "expires_at": c.expires_at.isoformat()}
            for c in containment.active()
        ]
        if applied:
            print(f"{len(applied)} containment(s) in force; on exit: {args.on_exit}", file=sys.stderr)
        await finish(containment, args.on_exit, poll_seconds=EXIT_POLL_SECONDS)
    finally:
        await scheduler.stop()
    result = report_to_dict(report)
    result["reconciled_orphan_rules"] = len(reconciled)
    result["containments_applied"] = applied
    result["containments"] = [{"id": c.id, "status": c.status} for c in containment.records()]
    return result


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    result = asyncio.run(run_once(args))
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"run-{datetime.now(UTC):%Y%m%dT%H%M%SZ}.json"
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print(f"\nreport: {path}", file=sys.stderr)
    return 0 if result["error"] is None else 1
