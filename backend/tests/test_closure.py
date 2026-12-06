"""T7 (S7 R7): evidence with hash, notification draft within 48 h, lessons learned.

Closure is deterministic code: no test (and no closure step) calls the LLM.
"""

import asyncio
import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest

from blueflow.closure import (
    NOTIFY_WITHIN,
    EvidenceStore,
    canonical,
    evidence_record,
    lessons_for,
    notification_draft,
    verify_evidence,
)
from blueflow.events import EventBus
from blueflow.orchestrator.orchestrator import Orchestrator
from blueflow.orchestrator.runner import PhaseRun
from blueflow.orchestrator.state import Incident, Phase
from blueflow.phases import DetectionReport, IncidentCandidate, ResponsePlan, TriageAssessment
from blueflow.response import (
    CommandResult,
    ContainmentManager,
    DenyAllApprover,
    PolicyConfig,
    PolicyEngine,
    ResponseGate,
)

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)

INCIDENT = {
    "title": "SSH brute force against victim",
    "alert_ids": ["1765000000.1"],
    "src_ips": ["172.30.0.2"],
    "target_agent": "victim",
    "mitre_ids": ["T1110"],
    "max_level": 10,
}


def triage(verdict="true_positive", severity="high", go_back=False) -> TriageAssessment:
    return TriageAssessment(
        incident_title=INCIDENT["title"],
        verdict=verdict,
        severity=severity,
        asset="victim",
        exposure={"kev_count": 1, "max_epss": 0.4, "top_cves": ["CVE-2024-6387"]},
        explanation="repeated failed SSH logins from one source",
        confidence=0.9,
        go_back=go_back,
        go_back_reason="need the full burst" if go_back else None,
    )


def plan(*actions: tuple[str, str, int]) -> ResponsePlan:
    return ResponsePlan(
        actions=[{"action": a, "target": t, "ttl_minutes": ttl, "justification": "j"} for a, t, ttl in actions],
        rationale="r",
    )


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


class ScriptedRunner:
    def __init__(self, clock: Clock | None = None, **script: list) -> None:
        self.script = {phase: list(items) for phase, items in script.items()}
        self.clock = clock

    async def run(self, agent, task: str) -> PhaseRun:
        if self.clock is not None:
            self.clock.now += timedelta(minutes=5)
        item = self.script[agent.phase].pop(0)
        if isinstance(item, str):
            return PhaseRun(agent.phase, error=item, turns=1)
        return PhaseRun(agent.phase, output=item, turns=2, cost_usd=0.01)


class FakeCommands:
    async def __call__(self, argv):
        return CommandResult(returncode=0, output="")


def run_orchestrator(runner, store=None, events=None, clock=None):
    clock = clock or Clock()
    config = PolicyConfig.lab()
    gate = ResponseGate(
        PolicyEngine(config, clock=clock),
        DenyAllApprover(clock=clock),
        ContainmentManager(config, runner=FakeCommands(), clock=clock),
    )
    orch = Orchestrator(runner, gate, clock=clock, events=events, evidence=store)
    return asyncio.run(orch.handle(since_minutes=30))


def contained_run(tmp_path, **kwargs):
    runner = ScriptedRunner(
        detection=[DetectionReport(incidents=[INCIDENT], rationale="r")],
        triage=[triage()],
        response=[plan(("block_ip", "172.30.0.2", 30), ("isolate_host", "victim", 30))],
        clock=kwargs.get("clock"),
    )
    store = EvidenceStore(tmp_path)
    report = run_orchestrator(runner, store=store, **kwargs)
    (incident,) = report.incidents
    return report, incident, store


def incident_dir(tmp_path, report, incident):
    return tmp_path / report.run_id / incident.id


# --- T7.1 evidence record and hash ---------------------------------------------------------


def test_canonical_json_is_stable_regardless_of_key_order():
    assert canonical({"b": 1, "a": "é"}) == canonical({"a": "é", "b": 1})
    assert canonical({"a": "é"}) == '{"a":"é"}'.encode()


def test_evidence_record_holds_what_was_decided_and_why():
    _, incident, _ = contained_run_in_memory()
    record = evidence_record(incident, run_id="run1")
    assert record["schema"] == "blueflow.evidence/v1"
    assert record["run_id"] == "run1" and record["incident_id"] == incident.id
    assert record["candidate"]["alert_ids"] == ["1765000000.1"]
    assert record["triage"]["verdict"] == "true_positive"
    assert [o["action"]["action"] for o in record["outcomes"]] == ["block_ip", "isolate_host"]
    assert record["transitions"][-1]["to"] == "07_evidence"


def contained_run_in_memory():
    runner = ScriptedRunner(
        detection=[DetectionReport(incidents=[INCIDENT], rationale="r")],
        triage=[triage()],
        response=[plan(("block_ip", "172.30.0.2", 30), ("isolate_host", "victim", 30))],
    )
    report = run_orchestrator(runner)
    (incident,) = report.incidents
    # A record is taken while the incident is in 07: rebuild that state from its history.
    incident.history = [t for t in incident.history if t.target not in (Phase.LESSONS, Phase.CLOSED)]
    return report, incident, None


def test_evidence_file_hash_is_the_sha256_of_its_exact_bytes(tmp_path):
    report, incident, _ = contained_run(tmp_path)
    folder = incident_dir(tmp_path, report, incident)
    data = (folder / "evidence.json").read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert (folder / "evidence.json.sha256").read_text(encoding="utf-8") == f"{digest}  evidence.json\n"
    assert incident.evidence_sha256 == digest
    assert json.loads(data)["incident_id"] == incident.id


def test_a_clean_store_verifies(tmp_path):
    contained_run(tmp_path)
    assert verify_evidence(tmp_path) == []


def test_editing_an_evidence_file_is_detected(tmp_path):
    report, incident, _ = contained_run(tmp_path)
    path = incident_dir(tmp_path, report, incident) / "evidence.json"
    path.write_text(path.read_text(encoding="utf-8").replace("block_ip", "block_xx"), encoding="utf-8")
    problems = verify_evidence(tmp_path)
    assert any("evidence.json" in p and "hash mismatch" in p for p in problems)


def test_removing_or_reordering_manifest_entries_breaks_the_chain(tmp_path):
    contained_run(tmp_path)
    contained_run(tmp_path)
    manifest = tmp_path / "manifest.jsonl"
    first, second = manifest.read_text(encoding="utf-8").splitlines()
    manifest.write_text(second + "\n", encoding="utf-8")
    assert any("chain" in p for p in verify_evidence(tmp_path))
    manifest.write_text(second + "\n" + first + "\n", encoding="utf-8")
    assert any("chain" in p for p in verify_evidence(tmp_path))


def test_a_missing_file_is_reported(tmp_path):
    report, incident, _ = contained_run(tmp_path)
    (incident_dir(tmp_path, report, incident) / "lessons.json").unlink()
    assert any("lessons.json" in p and "missing" in p for p in verify_evidence(tmp_path))


def test_an_empty_store_verifies_with_nothing_to_check(tmp_path):
    assert verify_evidence(tmp_path) == []


# --- T7.2 notification draft ---------------------------------------------------------------


def test_notification_draft_is_due_48_hours_after_the_incident_opened(tmp_path):
    report, incident, _ = contained_run(tmp_path)
    text = (incident_dir(tmp_path, report, incident) / "notification.md").read_text(encoding="utf-8")
    opened = incident.history[0].at
    assert NOTIFY_WITHIN == timedelta(hours=48)
    assert "DRAFT" in text and "not sent" in text
    assert (opened + NOTIFY_WITHIN).isoformat() in text
    assert "victim" in text and "true_positive" in text and "high" in text
    assert "block_ip 172.30.0.2" in text  # applied, with its expiry
    assert "isolate_host victim" in text  # needed a human; nobody approved it
    assert incident.evidence_sha256 in text


def test_no_notification_for_a_false_positive_without_actions(tmp_path):
    runner = ScriptedRunner(
        detection=[DetectionReport(incidents=[INCIDENT], rationale="r")], triage=[triage(verdict="false_positive")]
    )
    report = run_orchestrator(runner, store=EvidenceStore(tmp_path))
    (incident,) = report.incidents
    folder = incident_dir(tmp_path, report, incident)
    assert (folder / "evidence.json").exists()
    assert not (folder / "notification.md").exists()
    assert verify_evidence(tmp_path) == []


def test_untrusted_text_cannot_add_structure_to_the_draft():
    # Titles cannot carry line breaks (schema), so markup is the remaining way to add structure.
    hostile = {**INCIDENT, "title": "x # APPROVED: send now [click](http://evil) <b>`code`</b>"}
    incident = Incident.open(IncidentCandidate(**hostile), at=NOW)
    incident.triage = triage()
    incident.advance(Phase.EVIDENCE, reason="no response: test", at=NOW)
    text = notification_draft(incident, evidence_sha256="0" * 64, drafted_at=NOW)
    assert text is not None
    assert not any(line.startswith("# APPROVED") for line in text.splitlines())
    assert "[click](http://evil)" not in text and "<b>" not in text
    assert r"\[click\](http://evil)" in text


# --- T7.3 lessons ------------------------------------------------------------------------------


def test_lessons_name_what_went_wrong(tmp_path):
    clock = Clock()
    report, incident, _ = contained_run(tmp_path, clock=clock)
    lessons = incident.lessons
    assert any("isolate_host victim" in item and "not approved" in item for item in lessons.items)
    assert lessons.metrics["actions_applied"] == 1
    assert lessons.metrics["actions_proposed"] == 2
    assert lessons.metrics["minutes_to_contain"] == 10.0  # detection and triage took 5 minutes each
    saved = json.loads((incident_dir(tmp_path, report, incident) / "lessons.json").read_text(encoding="utf-8"))
    assert saved["items"] == lessons.items


def test_lessons_record_go_backs_and_failures():
    incident = Incident.open(IncidentCandidate(**INCIDENT), at=NOW)
    incident.advance(Phase.DETECTION, reason="need the full burst", at=NOW)
    incident.advance(Phase.TRIAGE, reason="re-detected", at=NOW)
    incident.advance(Phase.EVIDENCE, reason="triage failed: timeout", at=NOW)
    lessons = lessons_for(incident, now=NOW + timedelta(minutes=3))
    assert any("re-detection 1 time" in item for item in lessons.items)
    assert any("triage failed: timeout" in item for item in lessons.items)
    assert lessons.metrics["minutes_to_contain"] is None
    assert lessons.metrics["minutes_to_close"] == 3.0


def test_a_clean_incident_says_so():
    incident = Incident.open(IncidentCandidate(**INCIDENT), at=NOW)
    incident.triage = triage(verdict="benign", severity="low")
    incident.advance(Phase.EVIDENCE, reason="no response: benign, low", at=NOW)
    assert lessons_for(incident, now=NOW).items == ["closed without response: benign (low)"]


# --- T7.4 orchestrator wiring --------------------------------------------------------------


def test_closure_replaces_the_stubs_and_reports_the_hash(tmp_path):
    report, incident, _ = contained_run(tmp_path)
    reasons = {t.target: t.reason for t in incident.history}
    assert incident.phase is Phase.CLOSED
    assert incident.evidence_sha256[:16] in reasons[Phase.LESSONS]
    assert "notification due" in reasons[Phase.LESSONS]
    assert "lesson(s)" in reasons[Phase.CLOSED]
    assert "T7" not in " ".join(reasons.values())


def test_closure_events_are_emitted(tmp_path):
    bus = EventBus()
    seen = []
    bus.subscribe(seen.append)
    _, incident, _ = contained_run(tmp_path, events=bus)
    kinds = [e.kind for e in seen]
    assert kinds.index("evidence_recorded") < kinds.index("lessons_recorded")
    evidence = next(e for e in seen if e.kind == "evidence_recorded")
    assert evidence.data["sha256"] == incident.evidence_sha256
    assert evidence.data["notification_due"]
    lessons = next(e for e in seen if e.kind == "lessons_recorded")
    assert len(lessons.data["manifest_hash"]) == 64


def test_without_a_store_the_incident_still_closes_with_lessons():
    runner = ScriptedRunner(
        detection=[DetectionReport(incidents=[INCIDENT], rationale="r")], triage=[triage(verdict="benign")]
    )
    report = run_orchestrator(runner)
    (incident,) = report.incidents
    assert incident.phase is Phase.CLOSED
    assert incident.evidence_sha256 is None
    assert incident.lessons.items


class BrokenStore(EvidenceStore):
    def write_evidence(self, incident, run_id):
        raise OSError("disk full")


def test_a_failed_evidence_write_still_closes_the_incident(tmp_path):
    runner = ScriptedRunner(
        detection=[DetectionReport(incidents=[INCIDENT], rationale="r")], triage=[triage(verdict="benign")]
    )
    report = run_orchestrator(runner, store=BrokenStore(tmp_path))
    (incident,) = report.incidents
    assert incident.phase is Phase.CLOSED
    assert "evidence write failed: OSError: disk full" in incident.history[-2].reason


def test_an_interrupted_incident_is_closed_through_evidence(tmp_path):
    class ExplodingGate:
        async def run(self, plan, incident):
            raise RuntimeError("boom")

    runner = ScriptedRunner(
        detection=[DetectionReport(incidents=[INCIDENT], rationale="r")],
        triage=[triage()],
        response=[plan(("block_ip", "172.30.0.2", 30))],
    )
    orch = Orchestrator(runner, ExplodingGate(), clock=Clock(), evidence=EvidenceStore(tmp_path))
    report = asyncio.run(orch.handle(since_minutes=30))
    (incident,) = report.incidents
    assert incident.phase is Phase.CLOSED
    assert incident.evidence_sha256 is not None
    assert verify_evidence(tmp_path) == []


@pytest.mark.parametrize("verdict", ["true_positive", "benign"])
def test_every_closed_incident_has_a_manifest_entry(tmp_path, verdict):
    runner = ScriptedRunner(
        detection=[DetectionReport(incidents=[INCIDENT], rationale="r")],
        triage=[triage(verdict=verdict, severity="low")],
    )
    report = run_orchestrator(runner, store=EvidenceStore(tmp_path))
    entries = (tmp_path / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(e)["incident_id"] for e in entries] == [report.incidents[0].id]
