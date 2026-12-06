"""Human approval gate (R4): high-impact actions run only on an explicit, timely yes."""

import asyncio
from datetime import UTC, datetime

import pytest

from blueflow.phases import ProposedAction
from blueflow.response.approval import (
    ApprovalDecision,
    ApprovalRequest,
    CallbackApprover,
    DenyAllApprover,
)
from blueflow.response.policy import PolicyConfig, PolicyEngine

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


def request() -> ApprovalRequest:
    action = ProposedAction(action="isolate_host", target="victim", ttl_minutes=30, justification="test")
    decision = PolicyEngine(PolicyConfig.lab(), clock=lambda: NOW).evaluate(action)
    assert decision.verdict == "needs_approval"
    return ApprovalRequest(incident="SSH brute force against victim", decision=decision)


def decide(approver, req: ApprovalRequest) -> ApprovalDecision:
    return asyncio.run(approver.decide(req))


def test_default_approver_denies():
    result = decide(DenyAllApprover(clock=lambda: NOW), request())
    assert result.approved is False
    assert result.decided_at == NOW
    assert result.reason


def test_request_refuses_decisions_that_do_not_need_approval():
    action = ProposedAction(action="block_ip", target="172.30.0.2", ttl_minutes=10, justification="t")
    allowed = PolicyEngine(PolicyConfig.lab(), clock=lambda: NOW).evaluate(action)
    with pytest.raises(ValueError):
        ApprovalRequest(incident="x", decision=allowed)


def test_callback_approval_is_passed_through():
    async def human(req: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(approved=True, approver="analyst", reason="confirmed", decided_at=NOW)

    result = decide(CallbackApprover(human, timeout_seconds=1, clock=lambda: NOW), request())
    assert (result.approved, result.approver, result.reason) == (True, "analyst", "confirmed")


def test_callback_sees_the_action_it_approves():
    seen = []

    async def human(req: ApprovalRequest) -> ApprovalDecision:
        seen.append(req.decision.action)
        return ApprovalDecision(approved=False, approver="analyst", reason="no", decided_at=NOW)

    req = request()
    decide(CallbackApprover(human, timeout_seconds=1, clock=lambda: NOW), req)
    assert seen == [req.decision.action]


def test_silence_means_no():
    async def slow(req: ApprovalRequest) -> ApprovalDecision:
        await asyncio.sleep(5)
        return ApprovalDecision(approved=True, approver="late", reason="too late", decided_at=NOW)

    result = decide(CallbackApprover(slow, timeout_seconds=0.05, clock=lambda: NOW), request())
    assert result.approved is False
    assert "timed out" in result.reason


@pytest.mark.parametrize("answer", [True, "yes", None, {"approved": True}])
def test_anything_but_an_approval_decision_is_a_no(answer):
    async def odd(req: ApprovalRequest):
        return answer

    result = decide(CallbackApprover(odd, timeout_seconds=1, clock=lambda: NOW), request())
    assert result.approved is False


def test_a_failing_approver_is_a_no():
    async def broken(req: ApprovalRequest) -> ApprovalDecision:
        raise RuntimeError("UI disconnected")

    result = decide(CallbackApprover(broken, timeout_seconds=1, clock=lambda: NOW), request())
    assert result.approved is False
    assert "RuntimeError" in result.reason


def test_timeout_must_be_positive():
    async def human(req):  # pragma: no cover - never called
        raise AssertionError

    with pytest.raises(ValueError):
        CallbackApprover(human, timeout_seconds=0)


# --- T4 verifier probes (B2) -------------------------------------------------------


@pytest.mark.parametrize("approved", ["no", "false", 1, None])
def test_approval_decision_accepts_only_a_real_bool(approved):
    with pytest.raises(TypeError):
        ApprovalDecision(approved=approved, approver="h", reason="r", decided_at=NOW)
