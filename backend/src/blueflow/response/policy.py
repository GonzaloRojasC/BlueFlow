"""Deterministic response policy (R3, R4, R6).

The response agent only proposes actions. This module decides, without any LLM,
whether each proposal may run (``allow``), must wait for a human
(``needs_approval``) or is refused (``deny``), and says why. Rules:

- R3: targets must be on an allowlist (assets, users); protected and
  non-routable addresses are never blocked; executions per minute are capped.
- R4: high-impact actions, and blocks longer than a threshold, need approval.
- R5 support: each action kind has its own TTL cap.

Deny wins over approval; every reason is reported for the audit log (R6).
"""

from __future__ import annotations

import ipaddress
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Literal

from blueflow.phases import ProposedAction

Verdict = Literal["allow", "needs_approval", "deny"]

RATE_WINDOW = timedelta(minutes=1)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _frozen(mapping: Mapping[str, object]) -> Mapping:
    return MappingProxyType(dict(mapping))


@dataclass(frozen=True)
class PolicyConfig:
    # Asset name -> lab container that runs its containment (asset allowlist, R3).
    assets: Mapping[str, str]
    # Accounts that disable_user may lock.
    users: frozenset[str]
    # Addresses that are never blocked (the defended assets, gateways, the SIEM).
    protected_ips: frozenset[str]
    max_actions_per_minute: int = 5
    max_ttl_minutes: Mapping[str, int] = field(
        default_factory=lambda: _frozen(
            {"block_ip": 1440, "isolate_host": 240, "disable_user": 240, "monitor": 1440}
        )
    )
    approval_kinds: frozenset[str] = frozenset({"isolate_host", "disable_user"})
    block_ip_approval_over_minutes: int = 60

    @classmethod
    def lab(cls) -> PolicyConfig:
        """Policy for the BlueFlow lab (lab/compose.yaml: subnet 172.30.0.0/24)."""
        return cls(
            assets=_frozen({"victim": "blueflow-lab-victim-1"}),
            users=frozenset({"lab"}),
            protected_ips=frozenset({"172.30.0.10", "172.30.0.1"}),
        )


@dataclass(frozen=True)
class PolicyDecision:
    action: ProposedAction
    verdict: Verdict
    reasons: tuple[str, ...]


def _canonical(target: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """The address a target really names (``::ffff:a.b.c.d`` is IPv4 ``a.b.c.d``)."""
    ip = ipaddress.ip_address(target)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _unblockable(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Why an address can never be a block target, or None."""
    for attribute in ("is_loopback", "is_unspecified", "is_multicast", "is_link_local", "is_reserved"):
        if getattr(ip, attribute):
            return attribute.removeprefix("is_").replace("_", "-")
    return None


class PolicyEngine:
    def __init__(self, config: PolicyConfig, clock: Callable[[], datetime] = _utcnow):
        self._config = config
        self._clock = clock
        self._executions: deque[datetime] = deque()

    @property
    def config(self) -> PolicyConfig:
        return self._config

    def evaluate(self, action: ProposedAction) -> PolicyDecision:
        """Judge one proposal; does not count against the rate limit."""
        # The policy stands on its own: it re-checks what the schema already enforces.
        denials = self._target_denials(action) + self._ttl_denials(action) + self._rate_denials()
        if denials:
            return PolicyDecision(action, "deny", tuple(denials))
        approval = self._approval_reason(action)
        if approval:
            return PolicyDecision(action, "needs_approval", (approval,))
        return PolicyDecision(
            action, "allow", (f"{action.action} on {action.target} for {action.ttl_minutes} min is within policy",)
        )

    def record_execution(self) -> None:
        """Count one executed action against the per-minute limit."""
        self._executions.append(self._clock())

    # --- rules -------------------------------------------------------------------

    def _target_denials(self, action: ProposedAction) -> list[str]:
        if action.action == "block_ip":
            try:
                parsed = ipaddress.ip_address(action.target)
            except ValueError:
                return [f"{action.target!r} is not a plain IP address"]
            if getattr(parsed, "scope_id", None) is not None or str(parsed) != action.target:
                return [f"{action.target!r} is not a canonical IP address"]
            ip = _canonical(action.target)
            protected = {_canonical(address) for address in self._config.protected_ips}
            if ip in protected:
                return [f"{action.target} is a protected address"]
            why = _unblockable(ip)
            return [f"{action.target} is not blockable ({why})"] if why else []
        if action.action == "disable_user":
            if action.target not in self._config.users:
                return [f"user {action.target} is not on the user allowlist"]
            return []
        if action.target not in self._config.assets:
            return [f"asset {action.target} is not on the asset allowlist"]
        return []

    def _ttl_denials(self, action: ProposedAction) -> list[str]:
        cap = self._config.max_ttl_minutes.get(action.action, 0)
        if action.ttl_minutes < 1:
            return [f"TTL {action.ttl_minutes} min is not positive"]
        if action.ttl_minutes > cap:
            return [f"TTL {action.ttl_minutes} min exceeds the {cap} min cap for {action.action}"]
        return []

    def _rate_denials(self) -> list[str]:
        cutoff = self._clock() - RATE_WINDOW
        while self._executions and self._executions[0] <= cutoff:
            self._executions.popleft()
        if len(self._executions) >= self._config.max_actions_per_minute:
            return [f"rate limit: {self._config.max_actions_per_minute} actions per minute already executed"]
        return []

    def _approval_reason(self, action: ProposedAction) -> str | None:
        if action.action in self._config.approval_kinds:
            return f"{action.action} is high impact and needs human approval"
        if action.action == "block_ip" and action.ttl_minutes > self._config.block_ip_approval_over_minutes:
            return (
                f"block longer than {self._config.block_ip_approval_over_minutes} min needs human approval"
            )
        return None
