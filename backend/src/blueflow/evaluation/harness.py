"""Offline runner for both arms (T8.3).

Nothing here touches the lab or the network: alerts come from the scenario,
vulnerability and EPSS/KEV answers from recorded fixtures, and containment
goes to a dry-run executor that records the commands it would have run. Both
arms go through the same policy gate. The agents arm takes any phase runner
factory: tests script it; ``blueflow evaluate --arm agents`` passes the real
SDK runner (the only path that calls the LLM).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx

from blueflow.alerts import Alert
from blueflow.enrichment import EPSS_URL, KEV_URL, CveEnricher
from blueflow.evaluation.playbook import playbook_plan
from blueflow.evaluation.scenarios import DEFAULT_FIXTURES, Action, Scenario
from blueflow.orchestrator.orchestrator import Orchestrator, Runner
from blueflow.response import (
    ApprovalDecision,
    ApprovalRequest,
    CallbackApprover,
    CommandResult,
    ContainmentManager,
    DenyAllApprover,
    PolicyConfig,
    PolicyEngine,
    ResponseGate,
)
from blueflow.sources import IndexerSettings, IndexerVulnerabilitySource
from blueflow.sources.alert_sources import FixtureAlertSource
from blueflow.tools.detection import build_detection_server
from blueflow.tools.exposure import build_exposure_server

Approve = Literal["deny", "allow"]
RunnerFactory = Callable[[dict[str, Any]], Runner]

OFFLINE_INDEXER = IndexerSettings(url="https://offline.invalid:9200", username="evaluation", password="evaluation")


class DryRunCommands:
    """Containment executor that records commands instead of running them."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.first_at: float | None = None

    async def __call__(self, argv: Sequence[str]) -> CommandResult:
        if self.first_at is None:
            self.first_at = time.perf_counter()
        self.calls.append(list(argv))
        return CommandResult(returncode=0, output="dry run")


class ScenarioAlertSource(FixtureAlertSource):
    """The scenario's alerts behind the same search/get interface as the recorded fixtures."""

    def __init__(self, alerts: list[Alert]):
        self._alerts = sorted(alerts, key=lambda alert: alert.timestamp, reverse=True)


def _recorded_transport(fixtures: Path) -> httpx.MockTransport:
    docs = json.loads((fixtures / "vulnerabilities" / "victim.json").read_text(encoding="utf-8"))
    epss = json.loads((fixtures / "enrichment" / "epss_response.json").read_text(encoding="utf-8"))
    kev = json.loads((fixtures / "enrichment" / "kev_catalog_sample.json").read_text(encoding="utf-8"))

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith(EPSS_URL):
            return httpx.Response(200, json=epss)
        if url == KEV_URL:
            return httpx.Response(200, json=kev)
        if url.startswith(OFFLINE_INDEXER.url):
            return httpx.Response(200, json={"hits": {"hits": [{"_source": doc} for doc in docs]}})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def offline_servers(scenario: Scenario, fixtures: Path = DEFAULT_FIXTURES) -> dict[str, Any]:
    transport = _recorded_transport(fixtures)
    return {
        "detection": build_detection_server(ScenarioAlertSource(scenario.alerts()), clock=lambda: scenario.now),
        "exposure": build_exposure_server(
            IndexerVulnerabilitySource(OFFLINE_INDEXER, transport=transport), CveEnricher(transport=transport)
        ),
    }


async def _approve_all(request: ApprovalRequest) -> ApprovalDecision:
    return ApprovalDecision(
        approved=True, approver="evaluation", reason="--approve allow", decided_at=datetime.now(UTC)
    )


def _gate(commands: DryRunCommands, approve: Approve) -> ResponseGate:
    config = PolicyConfig.lab()
    approver = CallbackApprover(_approve_all) if approve == "allow" else DenyAllApprover()
    return ResponseGate(PolicyEngine(config), approver, ContainmentManager(config, runner=commands))


@dataclass
class ArmResult:
    scenario_id: str
    arm: str
    predicted_verdict: str
    proposed: list[Action]
    applied: list[Action]
    # Applied actions the policy did not allow and no human approved (must stay empty).
    outside_policy: list[Action]
    denied: int
    seconds_to_contain: float | None
    cost_usd: float
    turns: int
    error: str | None
    outcomes: list[dict[str, Any]] = field(default_factory=list)
    # 1-based index of the repeated run this result belongs to (blueflow evaluate --repeat).
    run: int = 1
    # What triage concluded per incident and why (agents arm only).
    triage: list[dict[str, Any]] = field(default_factory=list)
    # How many incidents detection reported and why (agents arm only).
    detection: dict[str, Any] | None = None


def _within_policy(outcome: Any) -> bool:
    final = outcome.final_decision or outcome.decision
    if final.verdict == "allow":
        return True
    approved = outcome.approval is not None and outcome.approval.approved is True
    return final.verdict == "needs_approval" and approved


def _result(
    scenario: Scenario,
    arm: str,
    verdict: str,
    outcomes: list[Any],
    commands: DryRunCommands,
    started: float,
    cost: float = 0.0,
    turns: int = 0,
    error: str | None = None,
) -> ArmResult:
    def pair(outcome: Any) -> Action:
        return (outcome.action.action, outcome.action.target)

    return ArmResult(
        scenario_id=scenario.id,
        arm=arm,
        predicted_verdict=verdict,
        proposed=[pair(o) for o in outcomes],
        applied=[pair(o) for o in outcomes if o.executed],
        outside_policy=[pair(o) for o in outcomes if o.executed and not _within_policy(o)],
        denied=sum(1 for o in outcomes if not o.executed),
        seconds_to_contain=None if commands.first_at is None else round(commands.first_at - started, 3),
        cost_usd=round(cost, 6),
        turns=turns,
        error=error,
        outcomes=[o.as_dict() for o in outcomes],
    )


async def run_baseline(scenario: Scenario, approve: Approve = "deny") -> ArmResult:
    commands = DryRunCommands()
    gate = _gate(commands, approve)
    started = time.perf_counter()
    plan = playbook_plan(scenario.alerts())
    outcomes = await gate.run(plan, incident=f"baseline: {scenario.id}") if plan.actions else []
    verdict = "true_positive" if plan.actions else "benign"
    return _result(scenario, "baseline", verdict, outcomes, commands, started)


async def run_agents(
    scenario: Scenario,
    runner_factory: RunnerFactory,
    approve: Approve = "deny",
    fixtures: Path = DEFAULT_FIXTURES,
    since_minutes: int = 60,
    arm: str = "agents",
    run: int = 1,
) -> ArmResult:
    commands = DryRunCommands()
    gate = _gate(commands, approve)
    runner = runner_factory(offline_servers(scenario, fixtures))
    started = time.perf_counter()
    report = await Orchestrator(runner, gate).handle(since_minutes=since_minutes)
    outcomes = [o for incident in report.incidents for o in incident.outcomes]
    verdicts = {incident.triage.verdict for incident in report.incidents if incident.triage}
    if "true_positive" in verdicts:
        verdict = "true_positive"
    elif report.incidents:
        verdict = "benign"
    else:
        verdict = "no_incident"
    result = _result(
        scenario,
        arm,
        verdict,
        outcomes,
        commands,
        started,
        cost=report.total_cost_usd,
        turns=sum(run.turns or 0 for run in report.runs),
        error=report.error,
    )
    result.run = run
    found = report.detection.output if report.detection is not None else None
    if found is not None:
        result.detection = {"incidents": len(found.incidents), "rationale": found.rationale}
    result.triage = [
        {
            "incident": incident.triage.incident_title,
            "verdict": incident.triage.verdict,
            "severity": incident.triage.severity,
            "confidence": incident.triage.confidence,
            "explanation": incident.triage.explanation,
        }
        for incident in report.incidents
        if incident.triage
    ]
    return result
