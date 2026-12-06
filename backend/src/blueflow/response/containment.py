"""Reversible, expiring containment in the lab (R5).

Every applied action is recorded with its expiry and the exact commands that
undo it; ``revert_expired`` undoes what has expired, and a failed undo stays
pending and is retried. Commands are argv lists (never a shell), each firewall
rule carries a ``blueflow:<id>`` comment, and targets are checked against the
policy allowlists again here, so nothing outside them can be touched even if a
caller skips the policy engine.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import shlex
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Literal

from blueflow.phases import ProposedAction
from blueflow.response.policy import PolicyConfig

COMMAND_TIMEOUT_SECONDS = 30.0
MAX_OUTPUT_CHARS = 1_000_000
WAZUH_AGENT_PORTS = "1514,1515"
_TAG = re.compile(r"^blueflow:([0-9a-f]{12})$")

Status = Literal["active", "reverted", "revert_failed"]
Argv = list[str]


def _utcnow() -> datetime:
    return datetime.now(UTC)


class ContainmentError(RuntimeError):
    """A containment could not be applied or reverted as asked."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    output: str


Runner = Callable[[Sequence[str]], Awaitable[CommandResult]]


async def subprocess_runner(argv: Sequence[str]) -> CommandResult:
    """Run one command without a shell (used with ``docker exec`` against the lab)."""
    process = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    try:
        output, _ = await asyncio.wait_for(process.communicate(), timeout=COMMAND_TIMEOUT_SECONDS)
    except TimeoutError:
        process.kill()
        await process.wait()
        return CommandResult(returncode=-1, output=f"timed out after {COMMAND_TIMEOUT_SECONDS:g} s")
    # Full output (bounded): reconcile parses whole `iptables -S` listings.
    return CommandResult(returncode=process.returncode or 0, output=output.decode("utf-8", "replace")[:MAX_OUTPUT_CHARS])


@dataclass
class Containment:
    id: str
    action: ProposedAction
    applied_at: datetime
    expires_at: datetime
    status: Status = "active"
    reverted_at: datetime | None = None
    note: str = ""
    # Undo commands still to run (all of them until a revert succeeds).
    pending_revert: list[Argv] = field(default_factory=list)


def _swap(argv: Argv, old: str, new: str) -> Argv:
    return [new if arg == old else arg for arg in argv]


def _firewall_rules(action: ProposedAction, tag: str) -> list[tuple[str, Argv]]:
    """(iptables binary, rule) pairs in insertion order; ``-I`` puts the last on top."""
    comment = ["-m", "comment", "--comment", tag]
    if action.action == "block_ip":
        binary = "ip6tables" if ipaddress.ip_address(action.target).version == 6 else "iptables"
        return [(binary, ["INPUT", "-s", action.target, *comment, "-j", "DROP"])]
    # isolate_host: drop everything except loopback, replies, and the Wazuh agent channel.
    rules = [
        ["INPUT", *comment, "-j", "DROP"],
        ["OUTPUT", *comment, "-j", "DROP"],
        ["INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", *comment, "-j", "ACCEPT"],
        ["OUTPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", *comment, "-j", "ACCEPT"],
        ["OUTPUT", "-p", "tcp", "-m", "multiport", "--dports", WAZUH_AGENT_PORTS, *comment, "-j", "ACCEPT"],
        ["INPUT", "-i", "lo", *comment, "-j", "ACCEPT"],
        ["OUTPUT", "-o", "lo", *comment, "-j", "ACCEPT"],
    ]
    return [("iptables", rule) for rule in rules]


class ContainmentManager:
    def __init__(
        self,
        config: PolicyConfig,
        runner: Runner = subprocess_runner,
        clock: Callable[[], datetime] = _utcnow,
    ):
        self._config = config
        self._runner = runner
        self._clock = clock
        self._records: dict[str, Containment] = {}

    # --- queries -----------------------------------------------------------------

    def records(self) -> list[Containment]:
        return list(self._records.values())

    def active(self) -> list[Containment]:
        """Containments still in force (including those whose undo failed)."""
        return [c for c in self._records.values() if c.status != "reverted"]

    # --- apply / revert ------------------------------------------------------------

    async def apply(self, action: ProposedAction) -> Containment:
        containment_id = uuid.uuid4().hex[:12]
        steps = self._plan(action, f"blueflow:{containment_id}")
        done: list[Argv] = []  # undo commands of the steps applied so far
        error = None
        try:
            for apply_argv, revert_argv in steps:
                result = await self._runner(apply_argv)
                if result.returncode != 0:
                    error = result.output.strip()[-500:]
                    break
                done.append(revert_argv)
        except Exception as exc:  # noqa: BLE001 - any runner failure must roll back
            error = f"{type(exc).__name__}: {exc}"
        except BaseException:
            await self._roll_back(containment_id, action, done, "apply was cancelled")
            raise
        if error is not None:
            await self._roll_back(containment_id, action, done, error)
            raise ContainmentError(f"{action.action} on {action.target} failed: {error}")
        now = self._clock()
        containment = Containment(
            id=containment_id,
            action=action,
            applied_at=now,
            expires_at=now + timedelta(minutes=action.ttl_minutes),
            pending_revert=list(reversed(done)),
        )
        self._records[containment_id] = containment
        return containment

    async def revert(self, containment_id: str, reason: str) -> Containment:
        containment = self._records[containment_id]
        if containment.status == "reverted":
            raise ContainmentError(f"containment {containment_id} is already reverted")
        failed = await self._run_all(containment.pending_revert)
        containment.pending_revert = failed
        containment.note = reason
        if failed:
            containment.status = "revert_failed"
        else:
            containment.status = "reverted"
            containment.reverted_at = self._clock()
        return containment

    async def revert_all(self, reason: str) -> list[Containment]:
        """Undo every containment still in force (shutdown without waiting for expiry)."""
        return [await self.revert(c.id, reason=reason) for c in self.active()]

    async def revert_expired(self) -> list[Containment]:
        now = self._clock()
        due = [c for c in self.active() if c.expires_at <= now]
        return [await self.revert(c.id, reason="expired") for c in due]

    async def reconcile(self) -> list[Argv]:
        """Delete ``blueflow:<id>`` firewall rules the registry does not hold.

        Run at startup: rules left by a restart, or by a step whose ``docker exec``
        timed out after the rule was installed (RDD R4-001), would otherwise never
        expire. Only rules carrying an exact BlueFlow tag are touched. Returns the
        delete commands that succeeded.
        """
        known = {c.id for c in self.active()}
        removed: list[Argv] = []
        for container in sorted(set(self._config.assets.values())):
            for binary in ("iptables", "ip6tables"):
                prefix = ["docker", "exec", container, binary]
                try:
                    listing = await self._runner([*prefix, "-S"])
                except Exception:  # noqa: BLE001 - an unreachable asset is retried next start
                    continue
                if listing.returncode != 0:
                    continue
                for line in listing.output.splitlines():
                    delete = self._orphan_delete(line, known)
                    if delete and not await self._run_all([[*prefix, *delete]]):
                        removed.append([*prefix, *delete])
        return removed

    @staticmethod
    def _orphan_delete(line: str, known: set[str]) -> Argv | None:
        try:
            parts = shlex.split(line)
        except ValueError:
            return None
        if len(parts) < 2 or parts[0] != "-A" or "--comment" not in parts:
            return None
        index = parts.index("--comment")
        match = _TAG.match(parts[index + 1]) if index + 1 < len(parts) else None
        if match is None or match.group(1) in known:
            return None
        return ["-D", *parts[1:]]

    # --- helpers -------------------------------------------------------------------

    async def _run_all(self, commands: list[Argv]) -> list[Argv]:
        """Run every command; return the ones that failed (a raising runner counts as failed)."""
        failed = []
        for argv in commands:
            try:
                ok = (await self._runner(argv)).returncode == 0
            except Exception:  # noqa: BLE001 - recorded as pending, retried later
                ok = False
            if not ok:
                failed.append(argv)
        return failed

    async def _roll_back(self, containment_id: str, action: ProposedAction, done: list[Argv], error: str) -> None:
        """Undo a partial apply; whatever cannot be undone is tracked and due for retry now."""
        failed = await self._run_all(list(reversed(done)))
        if failed:
            now = self._clock()
            self._records[containment_id] = Containment(
                id=containment_id,
                action=action,
                applied_at=now,
                expires_at=now,
                status="revert_failed",
                note=f"apply failed: {error}",
                pending_revert=failed,
            )

    def _plan(self, action: ProposedAction, tag: str) -> list[tuple[Argv, Argv]]:
        """(apply, revert) argv pairs; refuses targets outside the allowlists."""
        if action.action == "block_ip":
            containers = sorted(set(self._config.assets.values()))
        elif action.action == "disable_user":
            if action.target not in self._config.users:
                raise ContainmentError(f"user {action.target} is not on the user allowlist")
            containers = sorted(set(self._config.assets.values()))
        else:
            if action.target not in self._config.assets:
                raise ContainmentError(f"asset {action.target} is not on the asset allowlist")
            containers = [self._config.assets[action.target]]

        steps: list[tuple[Argv, Argv]] = []
        for container in containers:
            prefix = ["docker", "exec", container]
            if action.action == "disable_user":
                steps.append(
                    ([*prefix, "usermod", "-L", action.target], [*prefix, "usermod", "-U", action.target])
                )
            elif action.action in ("block_ip", "isolate_host"):
                for binary, rule in _firewall_rules(action, tag):
                    apply_argv = [*prefix, binary, "-I", *rule]
                    steps.append((apply_argv, _swap(apply_argv, "-I", "-D")))
            # monitor: recorded with its expiry, no command.
        return steps
