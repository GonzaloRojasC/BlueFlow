"""Reversible, expiring containment (R5): every action is recorded with its undo."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from blueflow.phases import ProposedAction
from blueflow.response.containment import CommandResult, ContainmentError, ContainmentManager
from blueflow.response.policy import PolicyConfig

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
VICTIM = ["docker", "exec", "blueflow-lab-victim-1"]


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


class FakeRunner:
    """Records argv lists; fails the calls whose index is in ``fail_at``."""

    def __init__(self, fail_at: set[int] | None = None) -> None:
        self.calls: list[list[str]] = []
        self.fail_at = fail_at or set()

    async def __call__(self, argv):
        self.calls.append(list(argv))
        if len(self.calls) - 1 in self.fail_at:
            return CommandResult(returncode=1, output="iptables: boom")
        return CommandResult(returncode=0, output="")


def action(kind: str, target: str, ttl: int = 30) -> ProposedAction:
    return ProposedAction(action=kind, target=target, ttl_minutes=ttl, justification="test")


def manager(runner: FakeRunner, clock: Clock | None = None) -> ContainmentManager:
    return ContainmentManager(PolicyConfig.lab(), runner=runner, clock=clock or Clock())


def run(coro):
    return asyncio.run(coro)


def test_block_ip_inserts_a_tagged_drop_rule_and_records_expiry():
    runner = FakeRunner()
    c = run(manager(runner).apply(action("block_ip", "172.30.0.2", ttl=45)))
    tag = f"blueflow:{c.id}"
    assert runner.calls == [
        [*VICTIM, "iptables", "-I", "INPUT", "-s", "172.30.0.2", "-m", "comment", "--comment", tag, "-j", "DROP"]
    ]
    assert c.status == "active"
    assert c.expires_at == NOW + timedelta(minutes=45)


def test_ipv6_block_uses_ip6tables():
    runner = FakeRunner()
    run(manager(runner).apply(action("block_ip", "2001:db8::7")))
    assert runner.calls[0][3] == "ip6tables"


def test_revert_deletes_exactly_the_rule_it_added():
    runner = FakeRunner()
    m = manager(runner)
    c = run(m.apply(action("block_ip", "172.30.0.2")))
    reverted = run(m.revert(c.id, reason="analyst"))
    added, removed = runner.calls
    assert removed == [arg if arg != "-I" else "-D" for arg in added]
    assert reverted.status == "reverted"
    assert m.active() == []


def test_isolation_keeps_loopback_and_the_wazuh_agent_and_reverts_in_reverse():
    runner = FakeRunner()
    m = manager(runner)
    c = run(m.apply(action("isolate_host", "victim")))
    applied = list(runner.calls)
    assert all(call[:3] == VICTIM and call[3] == "iptables" and call[4] == "-I" for call in applied)
    joined = [" ".join(call) for call in applied]
    assert joined[0].endswith("-j DROP") and "INPUT" in joined[0]
    assert any("--dports 1514,1515 " in j and "OUTPUT" in j for j in joined)
    assert any("-i lo" in j for j in joined) and any("-o lo" in j for j in joined)
    assert all(f"blueflow:{c.id}" in j for j in joined)
    run(m.revert(c.id, reason="done"))
    removed = runner.calls[len(applied):]
    assert removed == [[a if a != "-I" else "-D" for a in call] for call in reversed(applied)]


def test_disable_user_locks_and_unlocks_the_account():
    runner = FakeRunner()
    m = manager(runner)
    c = run(m.apply(action("disable_user", "lab")))
    run(m.revert(c.id, reason="done"))
    assert runner.calls == [[*VICTIM, "usermod", "-L", "lab"], [*VICTIM, "usermod", "-U", "lab"]]


def test_monitor_runs_nothing_but_is_recorded():
    runner = FakeRunner()
    m = manager(runner)
    c = run(m.apply(action("monitor", "victim")))
    assert runner.calls == []
    assert m.active() == [c]


@pytest.mark.parametrize(
    ("kind", "target"), [("isolate_host", "wazuh-manager"), ("disable_user", "root"), ("monitor", "nowhere")]
)
def test_targets_outside_the_allowlists_are_refused_before_any_command(kind: str, target: str):
    runner = FakeRunner()
    with pytest.raises(ContainmentError):
        run(manager(runner).apply(action(kind, target)))
    assert runner.calls == []


def test_a_failed_step_rolls_back_the_steps_already_applied():
    runner = FakeRunner(fail_at={2})
    m = manager(runner)
    with pytest.raises(ContainmentError, match="boom"):
        run(m.apply(action("isolate_host", "victim")))
    applied = runner.calls[:2]
    assert runner.calls[3:] == [[a if a != "-I" else "-D" for a in call] for call in reversed(applied)]
    assert m.active() == []


def test_expired_containments_are_reverted():
    runner, clock = FakeRunner(), Clock()
    m = manager(runner, clock)
    short = run(m.apply(action("block_ip", "172.30.0.2", ttl=10)))
    long = run(m.apply(action("block_ip", "172.30.0.3", ttl=60)))
    clock.now += timedelta(minutes=10)
    reverted = run(m.revert_expired())
    assert [c.id for c in reverted] == [short.id]
    assert [c.id for c in m.active()] == [long.id]
    assert reverted[0].reverted_at == clock.now


def test_failed_revert_stays_pending_and_is_retried():
    runner, clock = FakeRunner(fail_at={1}), Clock()
    m = manager(runner, clock)
    c = run(m.apply(action("block_ip", "172.30.0.2", ttl=5)))
    clock.now += timedelta(minutes=6)
    first = run(m.revert_expired())
    assert first[0].status == "revert_failed"
    assert m.active() == [first[0]]
    second = run(m.revert_expired())
    assert second[0].status == "reverted"
    assert second[0].id == c.id


def test_reverting_an_unknown_or_finished_containment_is_an_error():
    runner = FakeRunner()
    m = manager(runner)
    with pytest.raises(KeyError):
        run(m.revert("missing", reason="x"))
    c = run(m.apply(action("monitor", "victim")))
    run(m.revert(c.id, reason="x"))
    with pytest.raises(ContainmentError):
        run(m.revert(c.id, reason="again"))


def test_records_keep_the_history():
    runner = FakeRunner()
    m = manager(runner)
    c = run(m.apply(action("monitor", "victim")))
    run(m.revert(c.id, reason="analyst said so"))
    (record,) = m.records()
    assert record.status == "reverted"
    assert record.note == "analyst said so"
