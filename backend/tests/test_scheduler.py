"""Expiry sweeps and startup reconcile (R5): no containment outlives its TTL or a restart."""

import asyncio
from datetime import UTC, datetime, timedelta

from blueflow.phases import ProposedAction
from blueflow.response.containment import CommandResult, ContainmentManager
from blueflow.response.policy import PolicyConfig
from blueflow.response.scheduler import ContainmentScheduler

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
VICTIM = ["docker", "exec", "blueflow-lab-victim-1"]


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


class LabShell:
    """Fake lab: answers `iptables -S` with canned rules and records every command."""

    def __init__(self, v4: str = "", v6: str = "", fail_list: bool = False) -> None:
        self.rules = {"iptables": v4, "ip6tables": v6}
        self.fail_list = fail_list
        self.calls: list[list[str]] = []

    async def __call__(self, argv):
        self.calls.append(list(argv))
        if argv[-1] == "-S":
            if self.fail_list:
                return CommandResult(returncode=1, output="docker: not running")
            return CommandResult(returncode=0, output=self.rules[argv[3]])
        return CommandResult(returncode=0, output="")


def action(target: str, ttl: int) -> ProposedAction:
    return ProposedAction(action="block_ip", target=target, ttl_minutes=ttl, justification="t")


def deletes(shell: LabShell) -> list[list[str]]:
    return [c for c in shell.calls if "-D" in c]


def test_reconcile_removes_tagged_rules_the_registry_does_not_hold():
    v4 = "\n".join(
        [
            "-P INPUT ACCEPT",
            '-A INPUT -s 172.30.0.2/32 -m comment --comment "blueflow:aaaaaaaaaaaa" -j DROP',
            "-A INPUT -s 10.0.0.9/32 -j DROP",
            '-A OUTPUT -m comment --comment "other:aaaaaaaaaaaa" -j DROP',
        ]
    )
    v6 = '-A INPUT -s 2001:db8::7/128 -m comment --comment "blueflow:bbbbbbbbbbbb" -j DROP'
    shell = LabShell(v4=v4, v6=v6)
    manager = ContainmentManager(PolicyConfig.lab(), runner=shell, clock=Clock())
    removed = asyncio.run(manager.reconcile())
    assert deletes(shell) == [
        [*VICTIM, "iptables", "-D", "INPUT", "-s", "172.30.0.2/32", "-m", "comment", "--comment",
         "blueflow:aaaaaaaaaaaa", "-j", "DROP"],
        [*VICTIM, "ip6tables", "-D", "INPUT", "-s", "2001:db8::7/128", "-m", "comment", "--comment",
         "blueflow:bbbbbbbbbbbb", "-j", "DROP"],
    ]
    assert len(removed) == 2


def test_reconcile_keeps_rules_of_active_containments():
    shell = LabShell()
    manager = ContainmentManager(PolicyConfig.lab(), runner=shell, clock=Clock())
    c = asyncio.run(manager.apply(action("172.30.0.2", 30)))
    shell.rules["iptables"] = f'-A INPUT -s 172.30.0.2/32 -m comment --comment "blueflow:{c.id}" -j DROP'
    shell.calls.clear()
    assert asyncio.run(manager.reconcile()) == []
    assert deletes(shell) == []


def test_reconcile_ignores_lookalike_tags():
    v4 = "\n".join(
        [
            '-A INPUT -m comment --comment "blueflow:not-an-id" -j DROP',
            '-A INPUT -m comment --comment "xblueflow:aaaaaaaaaaaa" -j DROP',
            '-A INPUT -m comment --comment "blueflow:AAAAAAAAAAAA" -j DROP',
        ]
    )
    shell = LabShell(v4=v4)
    manager = ContainmentManager(PolicyConfig.lab(), runner=shell, clock=Clock())
    assert asyncio.run(manager.reconcile()) == []
    assert deletes(shell) == []


def test_reconcile_survives_an_unreachable_asset():
    shell = LabShell(fail_list=True)
    manager = ContainmentManager(PolicyConfig.lab(), runner=shell, clock=Clock())
    assert asyncio.run(manager.reconcile()) == []


def test_scheduler_tick_reverts_what_expired():
    shell, clock = LabShell(), Clock()
    manager = ContainmentManager(PolicyConfig.lab(), runner=shell, clock=clock)
    asyncio.run(manager.apply(action("172.30.0.2", 5)))
    scheduler = ContainmentScheduler(manager, interval_seconds=0.01)
    assert asyncio.run(scheduler.tick()) == []
    clock.now += timedelta(minutes=5)
    reverted = asyncio.run(scheduler.tick())
    assert [c.status for c in reverted] == ["reverted"]


def test_scheduler_runs_until_stopped_and_reports_sweeps():
    shell, clock = LabShell(), Clock()
    manager = ContainmentManager(PolicyConfig.lab(), runner=shell, clock=clock)
    swept = []

    async def scenario():
        await manager.apply(action("172.30.0.2", 1))
        clock.now += timedelta(minutes=2)
        scheduler = ContainmentScheduler(manager, interval_seconds=0.01, on_revert=swept.extend)
        scheduler.start()
        await asyncio.sleep(0.05)
        await scheduler.stop()
        return scheduler

    scheduler = asyncio.run(scenario())
    assert [c.status for c in swept] == ["reverted"]
    assert not scheduler.running


def test_scheduler_keeps_running_after_a_failing_sweep():
    class Exploding:
        def __init__(self) -> None:
            self.calls = 0

        async def revert_expired(self):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("boom")
            return []

    async def scenario():
        target = Exploding()
        scheduler = ContainmentScheduler(target, interval_seconds=0.01)
        scheduler.start()
        await asyncio.sleep(0.05)
        await scheduler.stop()
        return target, scheduler

    target, scheduler = asyncio.run(scenario())
    assert target.calls >= 2
    assert scheduler.errors and "boom" in scheduler.errors[0]


# --- T5 verifier probes (B1, A3) -----------------------------------------------------


def test_reconcile_sees_every_rule_of_a_long_listing_through_the_real_runner():
    import sys

    from blueflow.response.containment import subprocess_runner

    lines = [f'-A INPUT -s 10.0.0.{i}/32 -m comment --comment "blueflow:{i:012x}" -j DROP' for i in range(1, 41)]
    listing = asyncio.run(subprocess_runner([sys.executable, "-c", f"print({chr(10).join(lines)!r})"]))
    assert len(listing.output) > 2000
    assert sum("blueflow:" in line for line in listing.output.splitlines()) == 40


def test_scheduler_error_log_is_bounded():
    class AlwaysFails:
        async def revert_expired(self):
            raise RuntimeError("boom")

    async def scenario():
        scheduler = ContainmentScheduler(AlwaysFails(), interval_seconds=0.001)
        scheduler.start()
        await asyncio.sleep(0.3)
        await scheduler.stop()
        return scheduler

    scheduler = asyncio.run(scenario())
    assert 0 < len(scheduler.errors) <= ContainmentScheduler.MAX_ERRORS


# --- a crash with no restart: nothing times the containment out until something restarts ---


def test_an_expired_containment_outlives_a_crash_until_something_restarts():
    """No scheduler survives a dead process, so a crash with nobody bringing the service back
    up leaves the firewall rule in force forever: the clock moving past `expires_at` does
    nothing by itself, because nothing is left running to call `revert_expired`. Only a
    restart's own `reconcile()` (run fresh, against the same still-applied rule) cleans it up
    -- proving it is the restart that matters, not the passage of time.
    """
    shell, clock = LabShell(), Clock()
    pre_crash = ContainmentManager(PolicyConfig.lab(), runner=shell, clock=clock)
    c = asyncio.run(pre_crash.apply(action("172.30.0.2", ttl=5)))
    shell.calls.clear()

    # The process dies here: no scheduler, no further call of any kind on `pre_crash`.
    clock.now += timedelta(hours=6)  # six hours past the 5-minute TTL
    assert pre_crash.active() == [c]
    assert c.status == "active"
    assert deletes(shell) == []  # nobody ever asked for the -D that would undo it

    # The rule is still sitting in the real `iptables -S` the lab host would report.
    shell.rules["iptables"] = f'-A INPUT -s 172.30.0.2/32 -m comment --comment "blueflow:{c.id}" -j DROP'

    # A restart replaces the process (and its empty, freshly-created registry); `cli.py`
    # calls `reconcile()` at startup before anything else runs.
    post_restart = ContainmentManager(PolicyConfig.lab(), runner=shell, clock=clock)
    removed = asyncio.run(post_restart.reconcile())
    assert len(removed) == 1
    assert deletes(shell) == [
        [*VICTIM, "iptables", "-D", "INPUT", "-s", "172.30.0.2/32", "-m", "comment", "--comment",
         f"blueflow:{c.id}", "-j", "DROP"],
    ]
