"""Event bus and JSONL audit log (T6.1: S7 R6 full record of what was decided and why).

Every observable step of a run (phase runs, tool calls, transitions, gate
outcomes, reverts) is emitted as an ``Event`` with a run-wide sequence number.
Subscribers (the audit log, the WebSocket service) receive each event; one
failing subscriber never blocks the others or the run.

Payloads can carry attacker-influenced text (alert fields, tool results), so
every string is bounded, lists are capped and nesting is cut. Consumers must
still treat the text as untrusted data (the UI renders it as plain text).
"""

from __future__ import annotations

import contextlib
import json
import math
import threading
from collections import deque
from collections.abc import Callable, Iterator
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_TEXT = 2000
TRUNCATED = "…[truncated]"

Subscriber = Callable[["Event"], None]

# Run/incident context of the current task: asyncio tasks inherit a copy, so
# events emitted deep inside a phase (tool calls) carry the right ids.
_CONTEXT: ContextVar[dict[str, str]] = ContextVar("blueflow_event_context", default={})


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Event:
    seq: int
    at: datetime
    kind: str
    run_id: str | None = None
    incident_id: str | None = None
    phase: str | None = None
    data: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "at": self.at.isoformat(),
            "kind": self.kind,
            "run_id": self.run_id,
            "incident_id": self.incident_id,
            "phase": self.phase,
            "data": self.data,
        }


class EventBus:
    RECENT = 500
    MAX_ITEMS = 50
    MAX_DEPTH = 6

    def __init__(self, clock: Callable[[], datetime] = _utcnow):
        self._clock = clock
        self._seq = 0
        self._subscribers: list[Subscriber] = []
        self._recent: deque[Event] = deque(maxlen=self.RECENT)
        self._lock = threading.Lock()
        self.subscriber_errors = 0

    def subscribe(self, subscriber: Subscriber) -> Callable[[], None]:
        self._subscribers.append(subscriber)

        def unsubscribe() -> None:
            if subscriber in self._subscribers:
                self._subscribers.remove(subscriber)

        return unsubscribe

    def emit(
        self,
        kind: str,
        *,
        run_id: str | None = None,
        incident_id: str | None = None,
        phase: str | None = None,
        **data: Any,
    ) -> Event:
        context = _CONTEXT.get()
        run_id = run_id if run_id is not None else context.get("run_id")
        incident_id = incident_id if incident_id is not None else context.get("incident_id")
        phase = phase if phase is not None else context.get("phase")
        with self._lock:
            self._seq += 1
            event = Event(
                seq=self._seq,
                at=self._clock(),
                kind=kind,
                run_id=run_id,
                incident_id=incident_id,
                phase=phase,
                data=self._bound(data, 0),
            )
            self._recent.append(event)
        for subscriber in list(self._subscribers):
            try:
                subscriber(event)
            except Exception:  # noqa: BLE001 - a broken sink must not stop the run
                self.subscriber_errors += 1
        return event

    @contextlib.contextmanager
    def scope(self, **context: str) -> Iterator[None]:
        """Default ``run_id``/``incident_id``/``phase`` for events emitted inside the block."""
        token = _CONTEXT.set({**_CONTEXT.get(), **context})
        try:
            yield
        finally:
            _CONTEXT.reset(token)

    def recent(self) -> list[Event]:
        return list(self._recent)

    def _bound(self, value: Any, depth: int) -> Any:
        try:
            return self._bound_value(value, depth)
        except Exception:  # noqa: BLE001 - an odd value must never stop a run
            return "<unrepresentable value>"

    def _bound_value(self, value: Any, depth: int) -> Any:
        if value is None or isinstance(value, bool | int):
            return value
        if isinstance(value, float):
            # NaN/Infinity are not valid JSON: the UI would drop the whole message.
            return value if math.isfinite(value) else str(value)
        if isinstance(value, str):
            # Lone surrogates are valid Python text but cannot be encoded as UTF-8
            # (audit file, WebSocket frames): replace them.
            value = value.encode("utf-8", "replace").decode("utf-8")
            return value if len(value) <= MAX_TEXT else value[:MAX_TEXT] + TRUNCATED
        if isinstance(value, datetime):
            return value.isoformat()
        if depth >= self.MAX_DEPTH:
            return TRUNCATED
        if isinstance(value, dict):
            items = list(value.items())
            bounded = {
                str(self._bound(str(k), depth))[:200]: self._bound(v, depth + 1) for k, v in items[: self.MAX_ITEMS]
            }
            if len(items) > self.MAX_ITEMS:
                bounded[TRUNCATED] = len(items) - self.MAX_ITEMS
            return bounded
        if isinstance(value, list | tuple | set | frozenset):
            items = list(value)
            bounded_list = [self._bound(v, depth + 1) for v in items[: self.MAX_ITEMS]]
            if len(items) > self.MAX_ITEMS:
                bounded_list.append(TRUNCATED)
            return bounded_list
        return self._bound(str(value), depth)


class AuditLog:
    """Subscriber that appends each event as one JSON line (R6)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def __call__(self, event: Event) -> None:
        line = json.dumps(event.as_dict(), ensure_ascii=False)
        with self._lock, self.path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
