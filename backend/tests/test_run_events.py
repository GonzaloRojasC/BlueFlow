"""Run events (T6.2): SDK messages and orchestrator steps become bus events (S5 live graph, R6)."""

import asyncio

from claude_agent_sdk import AssistantMessage, TextBlock, ToolResultBlock, ToolUseBlock, UserMessage
from test_orchestrator import INCIDENT, NOW, ScriptedRunner, detection, orchestrator, plan, triage

from blueflow.events import EventBus
from blueflow.orchestrator.runner import sdk_observer


def collect() -> tuple[EventBus, list]:
    bus = EventBus(clock=lambda: NOW)
    seen: list = []
    bus.subscribe(seen.append)
    return bus, seen


# --- SDK messages ----------------------------------------------------------------------


def test_tool_use_and_text_blocks_become_events():
    bus, seen = collect()
    observe = sdk_observer(bus)
    observe(
        "detection",
        AssistantMessage(
            content=[
                TextBlock(text="Looking at the alerts."),
                ToolUseBlock(id="tu1", name="mcp__detection__list_alerts", input={"limit": 20}),
            ],
            model="m",
        ),
    )
    text, call = seen
    assert (text.kind, text.data) == ("agent_text", {"agent": "detection", "text": "Looking at the alerts."})
    assert call.kind == "tool_call"
    assert call.data == {
        "agent": "detection",
        "tool_use_id": "tu1",
        "tool": "mcp__detection__list_alerts",
        "server": "detection",
        "name": "list_alerts",
        "input": {"limit": 20},
    }


def test_tool_results_become_events_with_their_text():
    bus, seen = collect()
    observe = sdk_observer(bus)
    observe(
        "triage",
        UserMessage(
            content=[
                ToolResultBlock(tool_use_id="tu1", content=[{"type": "text", "text": "50 alerts"}], is_error=False),
                ToolResultBlock(tool_use_id="tu2", content="source unavailable", is_error=True),
            ]
        ),
    )
    ok, failed = seen
    assert ok.kind == "tool_result"
    assert ok.data == {"agent": "triage", "tool_use_id": "tu1", "content": "50 alerts", "is_error": False}
    assert failed.data["is_error"] is True and failed.data["content"] == "source unavailable"


def test_built_in_tool_names_are_kept_without_a_server():
    bus, seen = collect()
    sdk_observer(bus)("detection", AssistantMessage(content=[ToolUseBlock(id="t", name="StructuredOutput", input={})], model="m"))
    assert seen[0].data["server"] is None and seen[0].data["name"] == "StructuredOutput"


def test_other_messages_are_ignored():
    bus, seen = collect()
    sdk_observer(bus)("detection", UserMessage(content="plain prompt"))
    sdk_observer(bus)("detection", object())
    assert seen == []


# --- orchestrator ----------------------------------------------------------------------


def run_with_events(runner):
    bus, seen = collect()
    orch, commands = orchestrator(runner)
    orch._events = bus
    report = asyncio.run(orch.handle(since_minutes=30))
    return report, seen


def test_a_run_emits_its_story_in_order():
    runner = ScriptedRunner(
        detection=[detection(INCIDENT)], triage=[triage()], response=[plan(("block_ip", "172.30.0.2", 30))]
    )
    report, seen = run_with_events(runner)
    kinds = [e.kind for e in seen]
    assert kinds[0] == "run_started" and kinds[-1] == "run_finished"
    assert kinds.count("phase_started") == kinds.count("phase_finished") == 3
    assert "incident_opened" in kinds and "action_outcome" in kinds
    (incident,) = report.incidents
    transitions = [e for e in seen if e.kind == "transition"]
    assert [(t.data["from"], t.data["to"]) for t in transitions] == [
        (t.source.value, t.target.value) for t in incident.history
    ]
    assert len({e.run_id for e in seen}) == 1 and seen[0].run_id
    incident_events = [e for e in seen if e.kind in {"incident_opened", "transition", "action_outcome"}]
    assert {e.incident_id for e in incident_events} == {incident.id}
    assert all(t.phase == t.data["to"] for t in transitions)


def test_phase_events_carry_usage_and_errors():
    report, seen = run_with_events(ScriptedRunner(detection=["detection run failed: CLI not found"]))
    started, finished = (e for e in seen if e.kind.startswith("phase_"))
    assert started.data == {"agent": "detection"}
    assert finished.data["agent"] == "detection" and finished.data["ok"] is False
    assert "CLI not found" in finished.data["error"]
    assert seen[-1].kind == "run_finished" and "CLI not found" in seen[-1].data["error"]


def test_action_outcomes_are_emitted_with_the_gate_verdict():
    runner = ScriptedRunner(
        detection=[detection(INCIDENT)],
        triage=[triage()],
        response=[plan(("block_ip", "172.30.0.2", 30), ("isolate_host", "victim", 30))],
    )
    _, seen = run_with_events(runner)
    block, isolate = (e.data for e in seen if e.kind == "action_outcome")
    assert block["executed"] is True and block["containment"]["id"]
    assert isolate["verdict"] == "needs_approval" and isolate["executed"] is False
    assert isolate["approval"]["approved"] is False


def test_without_a_bus_nothing_is_emitted_and_runs_still_work():
    runner = ScriptedRunner(detection=[detection()])
    orch, _ = orchestrator(runner)
    report = asyncio.run(orch.handle(since_minutes=30))
    assert report.error is None


def test_the_triage_verdict_is_emitted_so_viewers_can_report_results():
    runner = ScriptedRunner(
        detection=[detection(INCIDENT)], triage=[triage(severity="high")], response=[plan(("block_ip", "172.30.0.2", 30))]
    )
    _, seen = run_with_events(runner)
    (assessed,) = (e for e in seen if e.kind == "triage_assessed")
    assert assessed.data == {
        "title": INCIDENT["title"],
        "verdict": "true_positive",
        "severity": "high",
        "asset": "victim",
        "confidence": 0.8,
        "explanation": "e",
        "go_back": False,
    }
    assert assessed.incident_id
