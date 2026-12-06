"""Response gate (S2): policy, then human approval, then reversible containment."""

import asyncio
from datetime import UTC, datetime, timedelta

from blueflow.phases import ProposedAction, ResponsePlan
from blueflow.response.approval import ApprovalDecision, CallbackApprover, DenyAllApprover
from blueflow.response.containment import CommandResult, ContainmentManager
from blueflow.response.gate import ResponseGate
from blueflow.response.policy import PolicyConfig, PolicyEngine

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
INCIDENT = "SSH brute force against victim"


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


class FakeRunner:
    def __init__(self, fail: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.fail = fail

    async def __call__(self, argv):
        self.calls.append(list(argv))
        return CommandResult(returncode=1 if self.fail else 0, output="boom" if self.fail else "")


def answer(approved: bool):
    async def human(request):
        return ApprovalDecision(approved=approved, approver="analyst", reason="test", decided_at=NOW)

    return CallbackApprover(human, timeout_seconds=1, clock=lambda: NOW)


def gate(approver=None, runner=None, clock=None, config=None):
    clock = clock or Clock()
    config = config or PolicyConfig.lab()
    runner = runner or FakeRunner()
    return (
        ResponseGate(
            PolicyEngine(config, clock=clock),
            approver or DenyAllApprover(clock=clock),
            ContainmentManager(config, runner=runner, clock=clock),
        ),
        runner,
    )


def plan(*actions: tuple[str, str, int]) -> ResponsePlan:
    return ResponsePlan(
        actions=[ProposedAction(action=k, target=t, ttl_minutes=ttl, justification="test") for k, t, ttl in actions],
        rationale="test",
    )


def run(g: ResponseGate, p: ResponsePlan):
    return asyncio.run(g.run(p, incident=INCIDENT))


def test_allowed_action_is_executed_and_recorded():
    g, runner = gate()
    (outcome,) = run(g, plan(("block_ip", "172.30.0.2", 30)))
    assert outcome.executed and outcome.containment is not None
    assert outcome.decision.verdict == "allow"
    assert outcome.approval is None
    assert len(runner.calls) == 1


def test_denied_action_never_reaches_the_lab():
    g, runner = gate()
    (outcome,) = run(g, plan(("block_ip", "172.30.0.10", 30)))
    assert not outcome.executed
    assert outcome.decision.verdict == "deny"
    assert runner.calls == []


def test_high_impact_action_without_a_human_is_not_executed():
    g, runner = gate()
    (outcome,) = run(g, plan(("isolate_host", "victim", 30)))
    assert not outcome.executed
    assert outcome.approval is not None and outcome.approval.approved is False
    assert runner.calls == []


def test_approved_high_impact_action_is_executed():
    g, runner = gate(approver=answer(True))
    (outcome,) = run(g, plan(("disable_user", "lab", 30)))
    assert outcome.executed
    assert outcome.approval.approved is True
    assert runner.calls == [["docker", "exec", "blueflow-lab-victim-1", "usermod", "-L", "lab"]]


def test_rejected_high_impact_action_is_not_executed():
    g, runner = gate(approver=answer(False))
    (outcome,) = run(g, plan(("disable_user", "lab", 30)))
    assert not outcome.executed
    assert runner.calls == []


def test_policy_is_rechecked_after_approval():
    clock = Clock()
    config = PolicyConfig(
        assets={"victim": "blueflow-lab-victim-1"}, users=frozenset({"lab"}), protected_ips=frozenset(),
        max_actions_per_minute=1,
    )

    async def slow_yes(request):
        # While the human decides, another action uses up the per-minute budget.
        g.policy.record_execution()
        return ApprovalDecision(approved=True, approver="analyst", reason="ok", decided_at=NOW)

    g, runner = gate(approver=CallbackApprover(slow_yes, timeout_seconds=1), clock=clock, config=config)
    (outcome,) = run(g, plan(("disable_user", "lab", 30)))
    assert not outcome.executed
    assert outcome.final_decision.verdict == "deny"
    assert runner.calls == []


def test_rate_limit_applies_across_the_plan():
    g, runner = gate()
    targets = [("block_ip", f"172.30.0.{i}", 10) for i in range(2, 9)]
    outcomes = run(g, plan(*targets))
    assert [o.executed for o in outcomes] == [True] * 5 + [False] * 2
    assert "rate limit" in outcomes[-1].decision.reasons[0]


def test_duplicate_of_an_active_containment_is_skipped():
    g, runner = gate()
    first, second = run(g, plan(("block_ip", "172.30.0.2", 30), ("block_ip", "172.30.0.2", 60)))
    assert first.executed and not second.executed
    assert "already active" in second.error
    assert len(runner.calls) == 1


def test_failed_execution_is_reported_not_raised():
    g, runner = gate(runner=FakeRunner(fail=True))
    (outcome,) = run(g, plan(("block_ip", "172.30.0.2", 30)))
    assert not outcome.executed
    assert "boom" in outcome.error


def test_failed_execution_does_not_use_the_rate_limit():
    g, _ = gate(runner=FakeRunner(fail=True))
    run(g, plan(*[("block_ip", "172.30.0.2", 10)] * 6))
    assert g.policy.evaluate(plan(("block_ip", "172.30.0.3", 10)).actions[0]).verdict == "allow"


def test_expired_containments_are_reverted_through_the_gate():
    clock = Clock()
    g, runner = gate(clock=clock)
    run(g, plan(("block_ip", "172.30.0.2", 10)))
    clock.now += timedelta(minutes=11)
    reverted = asyncio.run(g.revert_expired())
    assert len(reverted) == 1 and reverted[0].status == "reverted"
    assert runner.calls[1][4] == "-D"


# --- T4 verifier probes (B1, B2, A2) -------------------------------------------------


def test_truthy_non_bool_approval_never_executes():
    class Sloppy:
        async def decide(self, request):
            return type("Fake", (), {"approved": "no", "approver": "h", "reason": "r", "decided_at": NOW})()

    g, runner = gate(approver=Sloppy())
    (outcome,) = run(g, plan(("disable_user", "lab", 30)))
    assert not outcome.executed
    assert runner.calls == []


def test_runner_exception_is_reported_and_the_plan_continues():
    class Flaky(FakeRunner):
        async def __call__(self, argv):
            self.calls.append(list(argv))
            if len(self.calls) == 1:
                raise OSError("docker went away")
            return CommandResult(returncode=0, output="")

    g, runner = gate(runner=Flaky())
    first, second = run(g, plan(("block_ip", "172.30.0.2", 30), ("block_ip", "172.30.0.3", 30)))
    assert not first.executed and "OSError" in first.error
    assert second.executed


def test_approver_failure_is_reported_and_the_plan_continues():
    class Broken:
        async def decide(self, request):
            raise RuntimeError("UI crashed")

    g, runner = gate(approver=Broken())
    first, second = run(g, plan(("disable_user", "lab", 30), ("block_ip", "172.30.0.2", 30)))
    assert not first.executed and "RuntimeError" in first.error
    assert second.executed


def test_concurrent_plans_respect_the_rate_limit_and_duplicates():
    class Slow(FakeRunner):
        async def __call__(self, argv):
            await asyncio.sleep(0.01)
            return await super().__call__(argv)

    g, runner = gate(runner=Slow())

    async def many():
        plans = [plan(("block_ip", f"172.30.0.{i}", 10)) for i in range(2, 14)]
        plans += [plan(("block_ip", "172.30.0.200", 10))] * 3
        return await asyncio.gather(*(g.run(p, incident=INCIDENT) for p in plans))

    outcomes = [o for result in asyncio.run(many()) for o in result]
    assert sum(o.executed for o in outcomes) == 5
    assert len(runner.calls) == 5
