"""`blueflow run`: arguments and the JSON run report (no LLM, no lab)."""

import json

import pytest
from test_orchestrator import INCIDENT, ScriptedRunner, detection, handle, plan, triage

from blueflow.cli import parse_args, report_to_dict


def test_defaults_are_safe():
    args = parse_args(["run"])
    assert (args.since, args.model, args.approve) == (30, None, "deny")


def test_options_are_parsed():
    args = parse_args(["run", "--since", "15", "--model", "haiku", "--approve", "ask"])
    assert (args.since, args.model, args.approve) == (15, "haiku", "ask")


@pytest.mark.parametrize("argv", [["run", "--since", "0"], ["run", "--approve", "yes"], []])
def test_bad_arguments_are_refused(argv):
    with pytest.raises(SystemExit):
        parse_args(argv)


def test_report_is_json_with_phases_reasons_usage_and_outcomes():
    runner = ScriptedRunner(
        detection=[detection(INCIDENT)],
        triage=[triage()],
        response=[plan(("block_ip", "172.30.0.2", 30), ("isolate_host", "victim", 30))],
    )
    report, _ = handle(runner)
    data = json.loads(json.dumps(report_to_dict(report)))
    assert data["error"] is None
    assert [r["phase"] for r in data["runs"]] == ["detection", "triage", "response"]
    (incident,) = data["incidents"]
    assert incident["phase"] == "closed"
    assert incident["history"][0] == {
        "from": "01_sources", "to": "02_detection", "reason": "alerts read from the sources",
        "at": incident["history"][0]["at"],
    }
    block, isolate = incident["outcomes"]
    assert block["executed"] and block["containment"]["id"]
    assert isolate["verdict"] == "needs_approval"
    assert isolate["approval"]["approved"] is False and not isolate["executed"]


def test_failed_run_report_carries_the_error():
    report, _ = handle(ScriptedRunner(detection=["detection run failed: CLI not found"]))
    data = report_to_dict(report)
    assert "CLI not found" in data["error"]
    assert data["incidents"] == []
