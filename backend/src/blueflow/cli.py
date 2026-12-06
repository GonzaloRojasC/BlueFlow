"""``blueflow run`` (one orchestrated pass, T5.5) and ``blueflow serve`` (live service, T6.3).

Wires the live sources (Wazuh indexer, EPSS/KEV), the read-only MCP servers,
the phase runner, the response gate with the lab policy, a startup reconcile
and the expiry scheduler, then runs the orchestrator once and writes the run
report as JSON. Each run calls the LLM through the Claude Agent SDK.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from blueflow.closure import EvidenceStore, verify_evidence
from blueflow.models import DEFAULT_MODEL as _DEFAULT_MODEL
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
DEFAULT_EVIDENCE = Path("runs/evidence")
DEFAULT_EVAL = Path("runs/eval")
# Default model for every phase agent: after T8 (odd L59) haiku matched or beat sonnet on the
# evaluation scenarios at a fraction of the cost.
DEFAULT_MODEL = _DEFAULT_MODEL
EVIDENCE_HELP = "directory for hashed evidence, notification drafts and lessons (default runs/evidence)"


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="blueflow", description="BlueFlow defensive multi-agent response")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run one orchestrated pass over the lab")
    run.add_argument("--since", type=int, default=30, help="alert window in minutes (default 30)")
    run.add_argument("--model", default=DEFAULT_MODEL, help=f"model for every phase agent (default {DEFAULT_MODEL})")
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
    run.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE, help=EVIDENCE_HELP)

    srv = sub.add_parser("serve", help="live service: event stream and approvals for the UI over WebSocket")
    srv.add_argument("--host", default="127.0.0.1", help="loopback address to listen on (default 127.0.0.1)")
    srv.add_argument("--port", type=int, default=8765, help="WebSocket port (default 8765)")
    srv.add_argument(
        "--origin",
        action="append",
        default=None,
        help="allowed browser Origin; repeat for several (default: the Vite dev server on port 5173)",
    )
    srv.add_argument("--model", default=DEFAULT_MODEL, help=f"model for every phase agent (default {DEFAULT_MODEL})")
    srv.add_argument("--audit", type=Path, default=Path("runs/audit.jsonl"), help="JSONL audit log of every event")
    srv.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE, help=EVIDENCE_HELP)
    srv.add_argument(
        "--eval-dir", type=Path, default=DEFAULT_EVAL, help="evaluation reports the UI may list and read (default runs/eval)"
    )
    srv.add_argument(
        "--approval-timeout", type=float, default=300.0, help="seconds to wait for a human answer (default 300)"
    )
    srv.add_argument(
        "--on-exit",
        choices=("revert", "wait"),
        default="revert",
        help="revert: undo every containment when the service stops (default); wait: stay until they expire",
    )

    ver = sub.add_parser("verify-evidence", help="recompute every evidence hash and the manifest chain (T7)")
    ver.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE, help="evidence directory to check")

    ev = sub.add_parser("evaluate", help="run the labeled scenarios offline and score the hypotheses (T8)")
    ev.add_argument(
        "--arm",
        choices=("baseline", "agents", "both"),
        default="baseline",
        help="baseline: fixed playbook, no LLM (default); agents and both call the LLM once per phase and scenario",
    )
    ev.add_argument(
        "--model",
        action="append",
        default=None,
        help=f"model for the phase agents (default {DEFAULT_MODEL}); repeat it (--model haiku --model sonnet) "
        "for one agents arm per model",
    )
    ev.add_argument(
        "--repeat",
        type=int,
        default=1,
        help="run the agents arms this many times (1-10) to see run-to-run variation; the baseline is deterministic",
    )
    ev.add_argument(
        "--approve",
        choices=("deny", "allow"),
        default="deny",
        help="answer to high-impact approvals: deny (default, as with nobody connected) or allow (stress H3)",
    )
    ev.add_argument(
        "--reference-minutes",
        type=float,
        default=None,
        help="reference time to contain for H1 (for example a manual SOC time from the literature)",
    )
    ev.add_argument("--out", type=Path, default=Path("runs/eval"), help="directory for the JSON and markdown reports")

    args = parser.parse_args(argv)
    if args.command == "run" and args.since < 1:
        parser.error("--since must be at least 1")
    if args.command == "evaluate" and args.reference_minutes is not None:
        if not math.isfinite(args.reference_minutes) or args.reference_minutes <= 0:
            parser.error("--reference-minutes must be a positive number of minutes")
    if args.command == "evaluate" and not 1 <= args.repeat <= 10:
        parser.error("--repeat must be between 1 and 10")
    if args.command == "serve":
        from blueflow.service import check_host

        try:
            check_host(args.host)
        except ValueError as exc:
            parser.error(str(exc))
        if not 1 <= args.port <= 65535:
            parser.error("--port must be between 1 and 65535")
        if not math.isfinite(args.approval_timeout) or args.approval_timeout <= 0:
            parser.error("--approval-timeout must be a positive number of seconds")
    return args


def report_to_dict(report: RunReport) -> dict[str, Any]:
    """JSON-ready run report: phases with reasons, agent usage, gate outcomes (R6)."""
    return {
        "run_id": report.run_id,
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
                "outcomes": [o.as_dict() for o in inc.outcomes],
                "history": [t.as_dict() for t in inc.history],
                "evidence_sha256": inc.evidence_sha256,
                "lessons": inc.lessons.as_dict() if inc.lessons else None,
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


async def finish(manager: Any, mode: str, poll_seconds: float = 30.0, reason: str = "blueflow run exited") -> None:
    """Never leave containments behind a run or the service: undo them now, or wait for expiry."""
    if mode == "revert":
        await manager.revert_all(reason)
        return
    while manager.active():
        await asyncio.sleep(poll_seconds)


def _lab_servers() -> dict[str, Any]:
    # Imported here so `--help` and the tests do not need the SDK transport or the lab.
    from blueflow.enrichment import CveEnricher
    from blueflow.sources import IndexerAlertSource, IndexerSettings, IndexerVulnerabilitySource
    from blueflow.tools.detection import build_detection_server
    from blueflow.tools.exposure import build_exposure_server

    settings = IndexerSettings.from_env()
    return {
        "detection": build_detection_server(IndexerAlertSource(settings)),
        "exposure": build_exposure_server(IndexerVulnerabilitySource(settings), CveEnricher()),
    }


async def run_once(args: argparse.Namespace) -> dict[str, Any]:
    from blueflow.orchestrator.runner import PhaseRunner

    servers = _lab_servers()
    config = PolicyConfig.lab()
    containment = ContainmentManager(config)
    reconciled = await containment.reconcile()
    approver = CallbackApprover(_ask_on_terminal) if args.approve == "ask" else DenyAllApprover()
    gate = ResponseGate(PolicyEngine(config), approver, containment)
    scheduler = ContainmentScheduler(containment)
    scheduler.start()
    try:
        orchestrator = Orchestrator(PhaseRunner(servers, model=args.model), gate, evidence=EvidenceStore(args.evidence))
        report = await orchestrator.handle(since_minutes=args.since)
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


def make_run(
    runner_for: Callable[[str], Any], gate: Any, bus: Any, evidence: Any, default_model: str
) -> Callable[[int, str | None], Awaitable[None]]:
    """One orchestrator per run, on a runner for the model the UI asked for (already validated)."""

    async def run(since_minutes: int, model: str | None) -> None:
        orchestrator = Orchestrator(runner_for(model or default_model), gate, events=bus, evidence=evidence)
        await orchestrator.handle(since_minutes=since_minutes)

    return run


async def serve_forever(args: argparse.Namespace) -> None:
    """Long-running service: scheduler alive, events to the audit log and the UI (T6.3)."""
    from blueflow.chat import ChatAgent
    from blueflow.dashboard import dashboard_fn
    from blueflow.enrichment import CveEnricher
    from blueflow.events import AuditLog, EventBus
    from blueflow.orchestrator.runner import PhaseRunner, sdk_observer
    from blueflow.reports import ReportStore
    from blueflow.service import DEFAULT_ORIGINS, BlueFlowService, UiApprovals, start_server
    from blueflow.sources import IndexerAlertSource, IndexerSettings, IndexerVulnerabilitySource

    bus = EventBus()
    bus.subscribe(AuditLog(args.audit))
    servers = _lab_servers()
    config = PolicyConfig.lab()
    containment = ContainmentManager(config)
    reconciled = await containment.reconcile()
    bus.emit("service_started", reconciled_orphan_rules=len(reconciled), model=args.model)

    approvals = UiApprovals(bus)
    gate = ResponseGate(
        PolicyEngine(config), CallbackApprover(approvals.ask, timeout_seconds=args.approval_timeout), containment
    )

    def reverted(items: list[Any]) -> None:
        for c in items:
            bus.emit(
                "containment_reverted", containment_id=c.id, status=c.status, action=c.action.action, target=c.action.target
            )

    scheduler = ContainmentScheduler(containment, on_revert=reverted)

    def runner_for(model: str) -> PhaseRunner:
        return PhaseRunner(servers, model=model, on_message=sdk_observer(bus))

    run = make_run(runner_for, gate, bus, EvidenceStore(args.evidence), default_model=args.model)
    settings = IndexerSettings.from_env()
    dashboard = dashboard_fn(
        IndexerAlertSource(settings), IndexerVulnerabilitySource(settings), CveEnricher(), containment.active
    )
    service = BlueFlowService(
        bus, run, approvals, reports=ReportStore(args.evidence, args.eval_dir), chat=ChatAgent(), dashboard=dashboard
    )
    scheduler.start()
    server = await start_server(service, args.host, args.port, args.origin or DEFAULT_ORIGINS)
    print(f"blueflow serve: ws://{args.host}:{args.port} (audit: {args.audit}); Ctrl+C to stop", file=sys.stderr)
    try:
        await asyncio.Future()
    finally:
        server.close()
        await server.wait_closed()
        if args.on_exit == "revert":
            reverted(await containment.revert_all("blueflow serve stopped"))
        else:
            await finish(containment, "wait", poll_seconds=EXIT_POLL_SECONDS)
        await scheduler.stop()


def evaluation_models(args: argparse.Namespace) -> list[str]:
    """One agents arm per --model; haiku when none is given."""
    return list(args.model) if args.model else [DEFAULT_MODEL]


async def evaluate(args: argparse.Namespace) -> dict[str, Any]:
    """Every scenario through the chosen arms, offline; returns the summary."""
    from blueflow.evaluation import load_scenarios, run_agents, run_baseline, summarize

    scenarios = load_scenarios()
    models = evaluation_models(args)
    results = []
    if args.arm in ("baseline", "both"):
        results += [await run_baseline(scenario, approve=args.approve) for scenario in scenarios]
    if args.arm in ("agents", "both"):
        from blueflow.orchestrator.runner import PhaseRunner

        for model in models:
            arm = f"agents:{model}"

            def factory(servers: dict[str, Any], model: str = model) -> Any:
                return PhaseRunner(servers, model=model)

            for run in range(1, args.repeat + 1):
                for scenario in scenarios:
                    print(f"{arm} run {run}: {scenario.id}", file=sys.stderr)
                    results.append(await run_agents(scenario, factory, approve=args.approve, arm=arm, run=run))
    summary = summarize(scenarios, results, reference_minutes=args.reference_minutes)
    summary["arm"] = args.arm
    summary["approve"] = args.approve
    summary["models"] = models
    summary["repeat"] = args.repeat
    return summary


def evaluate_command(args: argparse.Namespace) -> int:
    from blueflow.evaluation import markdown

    summary = asyncio.run(evaluate(args))
    args.out.mkdir(parents=True, exist_ok=True)
    stem = args.out / f"eval-{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{args.arm}"
    text = markdown(summary)
    stem.with_suffix(".json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    stem.with_suffix(".md").write_text(text, encoding="utf-8")
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    # Model text may hold characters a legacy console cannot show; the files keep them intact.
    print(text.encode(encoding, "replace").decode(encoding))
    print(f"report: {stem.with_suffix('.json')}", file=sys.stderr)
    return 0


def verify_command(root: Path) -> int:
    """Print every evidence problem; exit 1 when there is any."""
    problems = verify_evidence(root)
    manifest = root / "manifest.jsonl"
    count = len(manifest.read_text(encoding="utf-8").splitlines()) if manifest.exists() else 0
    if problems:
        for problem in problems:
            print(f"FAIL {problem}")
        return 1
    print(f"{root}: {count} manifest entr{'y' if count == 1 else 'ies'}, all hashes match")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.command == "verify-evidence":
        return verify_command(args.evidence)
    if args.command == "evaluate":
        return evaluate_command(args)
    if args.command == "serve":
        try:
            asyncio.run(serve_forever(args))
        except KeyboardInterrupt:
            pass
        return 0
    result = asyncio.run(run_once(args))
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"run-{datetime.now(UTC):%Y%m%dT%H%M%SZ}.json"
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print(f"\nreport: {path}", file=sys.stderr)
    return 0 if result["error"] is None else 1
