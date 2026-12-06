"""`blueflow run`: arguments and the JSON run report (no LLM, no lab)."""

import json

import pytest
from test_orchestrator import INCIDENT, ScriptedRunner, detection, handle, plan, triage

from blueflow.cli import evaluation_models, parse_args, report_to_dict


def test_defaults_are_safe():
    args = parse_args(["run"])
    assert (args.since, args.model, args.approve) == (30, "haiku", "deny")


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


# --- T5 verifier probe (B2): containments must not outlive a one-shot run silently ---


class _Manager:
    def __init__(self, active: int) -> None:
        self._active = active
        self.reverted: list[str] = []

    def active(self):
        return [object()] * self._active

    async def revert(self, containment_id, reason):  # pragma: no cover - not used by revert_all
        raise AssertionError

    async def revert_all(self, reason):
        self.reverted.append(reason)
        self._active = 0
        return []


def test_on_exit_defaults_to_waiting_for_expiry():
    assert parse_args(["run"]).on_exit == "wait"
    assert parse_args(["run", "--on-exit", "revert"]).on_exit == "revert"


def test_revert_on_exit_reverts_everything():
    import asyncio

    from blueflow.cli import finish

    manager = _Manager(active=2)
    asyncio.run(finish(manager, mode="revert", poll_seconds=0.001))
    assert manager.reverted == ["blueflow run exited"]


def test_wait_on_exit_returns_once_nothing_is_active():
    import asyncio

    from blueflow.cli import finish

    manager = _Manager(active=1)

    async def scenario():
        async def expire_soon():
            await asyncio.sleep(0.02)
            manager._active = 0

        task = asyncio.create_task(expire_soon())
        await asyncio.wait_for(finish(manager, mode="wait", poll_seconds=0.005), timeout=1)
        await task

    asyncio.run(scenario())
    assert manager.reverted == []


# --- T6.3: `blueflow serve` ---


def test_serve_defaults_are_local_and_safe():
    args = parse_args(["serve"])
    assert (args.host, args.port, args.on_exit, args.approval_timeout) == ("127.0.0.1", 8765, "revert", 300.0)
    assert args.origin is None


def test_serve_options_are_parsed():
    args = parse_args(
        ["serve", "--port", "9000", "--origin", "http://localhost:4173", "--model", "haiku", "--on-exit", "wait"]
    )
    assert (args.port, args.origin, args.model, args.on_exit) == (9000, ["http://localhost:4173"], "haiku", "wait")


@pytest.mark.parametrize(
    "argv",
    [
        ["serve", "--host", "0.0.0.0"],
        ["serve", "--port", "0"],
        ["serve", "--port", "70000"],
        ["serve", "--approval-timeout", "0"],
        ["serve", "--approval-timeout", "nan"],
        ["serve", "--approval-timeout", "inf"],
    ],
)
def test_bad_serve_arguments_are_refused(argv):
    with pytest.raises(SystemExit):
        parse_args(argv)


# --- T7: evidence store and verification --------------------------------------------------


def test_run_and_serve_write_evidence_under_runs_by_default():
    assert str(parse_args(["run"]).evidence).replace("\\", "/") == "runs/evidence"
    assert str(parse_args(["serve"]).evidence).replace("\\", "/") == "runs/evidence"
    assert str(parse_args(["run", "--evidence", "x"]).evidence) == "x"


def test_report_carries_run_id_evidence_hash_and_lessons():
    runner = ScriptedRunner(detection=[detection(INCIDENT)], triage=[triage(verdict="benign")])
    report, _ = handle(runner)
    data = report_to_dict(report)
    assert data["run_id"] == report.run_id
    (incident,) = data["incidents"]
    assert incident["evidence_sha256"] is None  # this run had no evidence store
    assert incident["lessons"]["items"] == ["closed without response: benign (high)"]


def test_verify_evidence_exit_code_follows_the_result(tmp_path, capsys):
    from test_closure import contained_run

    from blueflow.cli import main

    contained_run(tmp_path)
    assert main(["verify-evidence", "--evidence", str(tmp_path)]) == 0
    assert "1 manifest entry, all hashes match" in capsys.readouterr().out
    lessons = next(tmp_path.glob("*/*/lessons.json"))
    lessons.write_text("{}", encoding="utf-8")
    assert main(["verify-evidence", "--evidence", str(tmp_path)]) == 1
    assert "lessons.json: hash mismatch" in capsys.readouterr().out


# --- T8: evaluation ----------------------------------------------------------------------


def test_evaluate_defaults_to_the_free_baseline_arm():
    args = parse_args(["evaluate"])
    assert (args.arm, args.approve, args.reference_minutes, args.model) == ("baseline", "deny", None, None)
    assert str(args.out).replace("\\", "/") == "runs/eval"


@pytest.mark.parametrize(
    "argv", [["evaluate", "--arm", "all"], ["evaluate", "--reference-minutes", "0"], ["evaluate", "--reference-minutes", "nan"]]
)
def test_bad_evaluate_arguments_are_refused(argv):
    with pytest.raises(SystemExit):
        parse_args(argv)


def test_evaluate_baseline_writes_json_and_markdown_reports(tmp_path, capsys):
    from blueflow.cli import main

    assert main(["evaluate", "--out", str(tmp_path)]) == 0
    (report,) = tmp_path.glob("eval-*.json")
    data = json.loads(report.read_text(encoding="utf-8"))
    assert set(data["arms"]) == {"baseline"}
    assert data["hypotheses"]["agents"]["H3"]["status"] == "not evaluated"
    assert report.with_suffix(".md").exists()
    out = capsys.readouterr().out
    assert "| ssh_bruteforce | baseline |" in out
    assert out.isascii()  # legacy Windows consoles mangle anything else


def test_evaluate_takes_several_models_and_a_repeat_count():
    args = parse_args(["evaluate", "--arm", "agents", "--model", "haiku", "--model", "sonnet", "--repeat", "3"])
    assert (args.model, args.repeat) == (["haiku", "sonnet"], 3)
    assert parse_args(["evaluate"]).repeat == 1


@pytest.mark.parametrize("value", ["0", "11"])
def test_evaluate_refuses_a_repeat_count_out_of_range(value):
    with pytest.raises(SystemExit):
        parse_args(["evaluate", "--repeat", value])


def test_haiku_is_the_default_model_everywhere():
    # Chosen after T8 (L59): as accurate as sonnet or better on the scenarios, at a fraction of the cost.
    assert parse_args(["serve"]).model == "haiku"
    assert evaluation_models(parse_args(["evaluate"])) == ["haiku"]
    assert evaluation_models(parse_args(["evaluate", "--model", "sonnet"])) == ["sonnet"]


def test_serve_reads_reports_from_the_evidence_and_eval_folders():
    args = parse_args(["serve"])
    assert str(args.eval_dir).replace("\\", "/") == "runs/eval"
    custom = parse_args(["serve", "--eval-dir", "elsewhere/eval"])
    assert str(custom.eval_dir).replace("\\", "/") == "elsewhere/eval"
