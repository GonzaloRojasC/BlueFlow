"""Deterministic response policy (R3, R4, R6): code, not the LLM, decides what may run."""

from datetime import UTC, datetime, timedelta

import pytest

from blueflow.phases import ProposedAction
from blueflow.response.policy import PolicyConfig, PolicyEngine

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


def action(kind: str, target: str, ttl: int = 30) -> ProposedAction:
    return ProposedAction(action=kind, target=target, ttl_minutes=ttl, justification="test")


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def engine(clock: Clock) -> PolicyEngine:
    return PolicyEngine(PolicyConfig.lab(), clock=clock)


def test_short_block_of_the_attacker_is_allowed(engine: PolicyEngine):
    decision = engine.evaluate(action("block_ip", "172.30.0.2"))
    assert decision.verdict == "allow"
    assert decision.reasons


@pytest.mark.parametrize(
    "ip",
    ["127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "169.254.1.1", "::1", "::ffff:127.0.0.1", "240.0.0.1"],
)
def test_non_routable_targets_are_denied(engine: PolicyEngine, ip: str):
    decision = engine.evaluate(action("block_ip", ip))
    assert decision.verdict == "deny"
    assert any("not blockable" in r for r in decision.reasons)


@pytest.mark.parametrize("ip", ["172.30.0.10", "172.30.0.1", "::ffff:172.30.0.10"])
def test_protected_addresses_are_never_blocked(engine: PolicyEngine, ip: str):
    decision = engine.evaluate(action("block_ip", ip))
    assert decision.verdict == "deny"
    assert any("protected" in r for r in decision.reasons)


def test_long_block_needs_approval(engine: PolicyEngine):
    assert engine.evaluate(action("block_ip", "172.30.0.2", ttl=120)).verdict == "needs_approval"


@pytest.mark.parametrize(("kind", "target"), [("isolate_host", "victim"), ("disable_user", "lab")])
def test_high_impact_actions_need_approval(engine: PolicyEngine, kind: str, target: str):
    decision = engine.evaluate(action(kind, target))
    assert decision.verdict == "needs_approval"
    assert any("human approval" in r for r in decision.reasons)


@pytest.mark.parametrize(
    ("kind", "target"),
    [("isolate_host", "wazuh-manager"), ("disable_user", "root"), ("monitor", "unknown-host")],
)
def test_targets_outside_the_allowlists_are_denied(engine: PolicyEngine, kind: str, target: str):
    decision = engine.evaluate(action(kind, target))
    assert decision.verdict == "deny"
    assert any("allowlist" in r for r in decision.reasons)


def test_monitor_of_a_known_asset_is_allowed(engine: PolicyEngine):
    assert engine.evaluate(action("monitor", "victim", ttl=1440)).verdict == "allow"


@pytest.mark.parametrize(("kind", "target", "ttl"), [("isolate_host", "victim", 241), ("disable_user", "lab", 600)])
def test_ttl_above_the_kind_cap_is_denied(engine: PolicyEngine, kind: str, target: str, ttl: int):
    decision = engine.evaluate(action(kind, target, ttl=ttl))
    assert decision.verdict == "deny"
    assert any("TTL" in r for r in decision.reasons)


def test_deny_wins_over_approval(engine: PolicyEngine):
    # Unknown host and too long: both reasons are reported, the verdict is deny.
    decision = engine.evaluate(action("isolate_host", "other", ttl=1000))
    assert decision.verdict == "deny"
    assert len(decision.reasons) >= 2


def test_actions_per_minute_are_limited(engine: PolicyEngine, clock: Clock):
    limit = PolicyConfig.lab().max_actions_per_minute
    for _ in range(limit):
        assert engine.evaluate(action("block_ip", "172.30.0.2")).verdict == "allow"
        engine.record_execution()
    decision = engine.evaluate(action("block_ip", "172.30.0.2"))
    assert decision.verdict == "deny"
    assert any("rate limit" in r for r in decision.reasons)
    clock.now += timedelta(seconds=61)
    assert engine.evaluate(action("block_ip", "172.30.0.2")).verdict == "allow"


def test_evaluation_alone_does_not_consume_the_rate_limit(engine: PolicyEngine):
    for _ in range(50):
        engine.evaluate(action("block_ip", "172.30.0.2"))
    assert engine.evaluate(action("block_ip", "172.30.0.2")).verdict == "allow"


def test_decision_records_the_action_it_judged(engine: PolicyEngine):
    proposed = action("block_ip", "172.30.0.2")
    assert engine.evaluate(proposed).action == proposed


# --- T4 verifier probes (A4): the policy stands on its own, even without the schema ---


@pytest.mark.parametrize("target", ["2001:db8::1%x", "172.030.0.10", "-s", "10.0.0.0/8", ""])
def test_malformed_ip_targets_are_denied_not_raised(engine: PolicyEngine, target: str):
    bad = ProposedAction.model_construct(action="block_ip", target=target, ttl_minutes=10, justification="t")
    assert engine.evaluate(bad).verdict == "deny"


@pytest.mark.parametrize("ttl", [0, -5])
def test_non_positive_ttl_is_denied(engine: PolicyEngine, ttl: int):
    bad = ProposedAction.model_construct(action="block_ip", target="172.30.0.2", ttl_minutes=ttl, justification="t")
    assert engine.evaluate(bad).verdict == "deny"
