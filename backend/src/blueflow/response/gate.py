"""Response gate: the code path between a proposed plan and the lab (S2).

For each proposed action, in order:

1. the deterministic policy judges it (deny stops here);
2. if it needs approval, a human must say yes in time;
3. the policy judges it again (the rate limit may have moved while waiting);
4. it is skipped if the same action already holds on the same target;
5. the containment manager applies it, with expiry and undo.

Every step's result is kept in an ``ActionOutcome`` for the audit log (R6).
Failures are reported, never raised, so one bad action does not stop the rest.
Steps 3-5 hold a lock, so concurrent plans cannot exceed the rate limit or
apply the same containment twice; waiting for a human does not hold it.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from blueflow.phases import ProposedAction, ResponsePlan
from blueflow.response.approval import ApprovalDecision, ApprovalRequest, Approver
from blueflow.response.containment import Containment, ContainmentError, ContainmentManager
from blueflow.response.policy import PolicyDecision, PolicyEngine


@dataclass(frozen=True)
class ActionOutcome:
    action: ProposedAction
    decision: PolicyDecision
    approval: ApprovalDecision | None = None
    # Decision after approval; the same as ``decision`` when no approval was needed.
    final_decision: PolicyDecision | None = None
    containment: Containment | None = None
    error: str | None = None

    @property
    def executed(self) -> bool:
        return self.containment is not None

    def as_dict(self) -> dict[str, Any]:
        """JSON-ready record of every gate step for this action (R6)."""
        return {
            "action": self.action.model_dump(),
            "verdict": self.decision.verdict,
            "reasons": list(self.decision.reasons),
            "final_verdict": self.final_decision.verdict if self.final_decision else None,
            "approval": None
            if self.approval is None
            else {"approved": self.approval.approved, "approver": self.approval.approver, "reason": self.approval.reason},
            "executed": self.executed,
            "containment": None
            if self.containment is None
            else {"id": self.containment.id, "expires_at": self.containment.expires_at.isoformat()},
            "error": self.error,
        }


class ResponseGate:
    def __init__(self, policy: PolicyEngine, approver: Approver, containment: ContainmentManager):
        self.policy = policy
        self.approver = approver
        self.containment = containment
        self._lock = asyncio.Lock()

    async def run(self, plan: ResponsePlan, incident: str) -> list[ActionOutcome]:
        return [await self._handle(action, incident) for action in plan.actions]

    async def revert_expired(self) -> list[Containment]:
        return await self.containment.revert_expired()

    async def _handle(self, action: ProposedAction, incident: str) -> ActionOutcome:
        decision = self.policy.evaluate(action)
        if decision.verdict == "deny":
            return ActionOutcome(action, decision, final_decision=decision)

        approval = None
        if decision.verdict == "needs_approval":
            try:
                approval = await self.approver.decide(ApprovalRequest(incident=incident, decision=decision))
            except Exception as exc:  # noqa: BLE001 - a broken approver is a no
                error = f"approver failed: {type(exc).__name__}"
                return ActionOutcome(action, decision, final_decision=decision, error=error)
            # Only an explicit, real True approves (fail closed on anything else).
            if getattr(approval, "approved", None) is not True:
                return ActionOutcome(action, decision, approval, final_decision=decision)

        async with self._lock:
            final = self.policy.evaluate(action)
            if final.verdict == "deny":
                return ActionOutcome(action, decision, approval, final_decision=final)
            if self._already_active(action):
                return ActionOutcome(
                    action, decision, approval, final, error=f"{action.action} on {action.target} is already active"
                )
            try:
                containment = await self.containment.apply(action)
            except Exception as exc:  # noqa: BLE001 - reported in the outcome, the plan goes on
                message = str(exc) if isinstance(exc, ContainmentError) else f"{type(exc).__name__}: {exc}"
                return ActionOutcome(action, decision, approval, final, error=message)
            self.policy.record_execution()
            return ActionOutcome(action, decision, approval, final, containment=containment)

    def _already_active(self, action: ProposedAction) -> bool:
        return any(
            c.action.action == action.action and c.action.target == action.target for c in self.containment.active()
        )
