"""Human approval gate (R4, S9 "Acciones destructivas con aprobación humana").

An action the policy marks ``needs_approval`` runs only if an approver answers
with an explicit ``ApprovalDecision(approved=True)`` in time. Silence, errors
and any other answer count as no. The default approver denies everything; the
UI approver (T6) plugs in through ``CallbackApprover``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from blueflow.response.policy import PolicyDecision

DEFAULT_TIMEOUT_SECONDS = 300.0


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class ApprovalRequest:
    incident: str
    decision: PolicyDecision

    def __post_init__(self) -> None:
        if self.decision.verdict != "needs_approval":
            raise ValueError(f"policy verdict is {self.decision.verdict}, not needs_approval")


@dataclass(frozen=True)
class ApprovalDecision:
    approved: bool
    approver: str
    reason: str
    decided_at: datetime

    def __post_init__(self) -> None:
        # Fail closed on sloppy approvers: "no", "false" or 1 must never read as a yes.
        if type(self.approved) is not bool:
            raise TypeError(f"approved must be a bool, not {type(self.approved).__name__}")


class Approver(Protocol):
    async def decide(self, request: ApprovalRequest) -> ApprovalDecision: ...


class DenyAllApprover:
    """Safe default when no human is connected."""

    def __init__(self, clock: Callable[[], datetime] = _utcnow):
        self._clock = clock

    async def decide(self, request: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(
            approved=False,
            approver="policy:deny-by-default",
            reason="no human approver is connected",
            decided_at=self._clock(),
        )


class CallbackApprover:
    """Asks a human through an async callback; a late, failed or odd answer is a no."""

    def __init__(
        self,
        callback: Callable[[ApprovalRequest], Awaitable[object]],
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        clock: Callable[[], datetime] = _utcnow,
    ):
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self._callback = callback
        self._timeout = timeout_seconds
        self._clock = clock

    async def decide(self, request: ApprovalRequest) -> ApprovalDecision:
        try:
            answer = await asyncio.wait_for(self._callback(request), timeout=self._timeout)
        except TimeoutError:
            return self._no(f"approval timed out after {self._timeout:g} s")
        except Exception as exc:  # noqa: BLE001 - any approver failure must mean "no"
            return self._no(f"approver failed: {type(exc).__name__}")
        if not isinstance(answer, ApprovalDecision):
            return self._no(f"approver returned {type(answer).__name__}, not an ApprovalDecision")
        return answer

    def _no(self, reason: str) -> ApprovalDecision:
        return ApprovalDecision(approved=False, approver="policy:fail-closed", reason=reason, decided_at=self._clock())
