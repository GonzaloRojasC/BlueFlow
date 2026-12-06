"""Phase runner: one SDK query per phase, validated output, usage recorded (S1, R2, S9).

The SDK is replaced by a fake ``query`` so no test calls the LLM.
"""

import asyncio

import pytest
from claude_agent_sdk import AssistantMessage, ResultMessage, TextBlock

from blueflow.orchestrator.runner import PhaseRunner
from blueflow.phases import DetectionReport
from blueflow.phases.agents import PHASE_AGENTS

SERVERS = {"detection": {"type": "sdk", "name": "detection"}, "exposure": {"type": "sdk", "name": "exposure"}}

REPORT = {
    "incidents": [
        {
            "title": "SSH brute force against victim",
            "alert_ids": ["1765000000.1"],
            "src_ips": ["172.30.0.2"],
            "target_agent": "victim",
            "mitre_ids": ["T1110"],
            "max_level": 10,
        }
    ],
    "needs_more_data": False,
    "rationale": "24 failed logins from one source.",
}


def result(structured=REPORT, *, is_error=False, subtype="success", turns=3, cost=0.01, denials=None, errors=None):
    return ResultMessage(
        subtype=subtype,
        duration_ms=1200,
        duration_api_ms=900,
        is_error=is_error,
        num_turns=turns,
        session_id="s1",
        total_cost_usd=cost,
        structured_output=structured,
        permission_denials=denials,
        errors=errors,
    )


class FakeQuery:
    def __init__(self, *messages, raises: Exception | None = None) -> None:
        self.messages = messages
        self.raises = raises
        self.calls: list[tuple[str, object]] = []

    def __call__(self, *, prompt, options):
        self.calls.append((prompt, options))

        async def stream():
            if self.raises:
                raise self.raises
            for message in self.messages:
                yield message

        return stream()


def run(query, task="Review recent alerts.", **kwargs):
    runner = PhaseRunner(SERVERS, query=query, **kwargs)
    return asyncio.run(runner.run(PHASE_AGENTS["detection"], task))


def test_valid_structured_output_becomes_the_phase_model():
    query = FakeQuery(result())
    phase_run = run(query)
    assert phase_run.ok
    assert isinstance(phase_run.output, DetectionReport)
    assert phase_run.output.incidents[0].src_ips == ["172.30.0.2"]
    assert (phase_run.turns, phase_run.cost_usd, phase_run.denials) == (3, 0.01, 0)


def test_the_query_gets_the_task_and_the_agent_options():
    query = FakeQuery(result())
    run(query, task="Look at the last hour.")
    prompt, options = query.calls[0]
    assert prompt == "Look at the last hour."
    assert options.allowed_tools[:-1] == PHASE_AGENTS["detection"].allowed_tools
    assert options.tools == []
    assert options.permission_mode == "dontAsk"
    assert set(options.mcp_servers) == {"detection"}


def test_model_override_is_passed_to_the_options():
    query = FakeQuery(result())
    run(query, model="haiku")
    assert query.calls[0][1].model == "haiku"


def test_invalid_output_is_an_error_not_a_model():
    bad = {**REPORT, "incidents": [{**REPORT["incidents"][0], "src_ips": ["172.30.0.2; rm -rf /"]}]}
    phase_run = run(FakeQuery(result(structured=bad)))
    assert not phase_run.ok and phase_run.output is None
    assert "src_ips" in phase_run.error


def test_missing_structured_output_is_an_error():
    phase_run = run(FakeQuery(result(structured=None)))
    assert not phase_run.ok
    assert "DetectionReport" in phase_run.error


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"is_error": True, "subtype": "success", "errors": ["API 529"]}, "API 529"),
        ({"subtype": "error_max_turns"}, "error_max_turns"),
        ({"subtype": "error_max_structured_output_retries"}, "error_max_structured_output_retries"),
    ],
)
def test_failed_runs_are_errors(kwargs, expected):
    phase_run = run(FakeQuery(result(**kwargs)))
    assert not phase_run.ok
    assert expected in phase_run.error


def test_no_result_message_is_an_error():
    text = AssistantMessage(content=[TextBlock(text="hi")], model="m")
    phase_run = run(FakeQuery(text))
    assert not phase_run.ok
    assert "no result" in phase_run.error


def test_sdk_failure_is_reported_not_raised():
    phase_run = run(FakeQuery(raises=RuntimeError("CLI not found")))
    assert not phase_run.ok
    assert "RuntimeError" in phase_run.error


def test_permission_denials_are_counted():
    denials = [{"tool_name": "Bash", "tool_use_id": "t1", "tool_input": {}}]
    phase_run = run(FakeQuery(result(denials=denials)))
    assert phase_run.ok and phase_run.denials == 1


def test_every_message_is_offered_to_the_observer():
    seen = []
    text = AssistantMessage(content=[TextBlock(text="thinking")], model="m")
    run(FakeQuery(text, result()), on_message=lambda phase, message: seen.append((phase, type(message).__name__)))
    assert seen == [("detection", "AssistantMessage"), ("detection", "ResultMessage")]


def test_a_failing_observer_does_not_break_the_run():
    def broken(phase, message):
        raise RuntimeError("bus down")

    phase_run = run(FakeQuery(result()), on_message=broken)
    assert phase_run.ok
