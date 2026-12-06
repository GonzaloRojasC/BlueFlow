"""Periodic expiry sweep for containments (R5).

``ContainmentScheduler`` calls ``revert_expired`` every ``interval_seconds``
until stopped. A failing sweep is recorded and the loop keeps going, so one
bad command cannot stop every later expiry.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections import deque
from collections.abc import Callable
from typing import Any, Protocol

DEFAULT_INTERVAL_SECONDS = 30.0


class Expiring(Protocol):
    async def revert_expired(self) -> list[Any]: ...


class ContainmentScheduler:
    MAX_ERRORS = 100

    def __init__(
        self,
        manager: Expiring,
        interval_seconds: float = DEFAULT_INTERVAL_SECONDS,
        on_revert: Callable[[list[Any]], None] | None = None,
    ):
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        self._manager = manager
        self._interval = interval_seconds
        self._on_revert = on_revert
        self._task: asyncio.Task[None] | None = None
        self.errors: deque[str] = deque(maxlen=self.MAX_ERRORS)

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def tick(self) -> list[Any]:
        reverted = await self._manager.revert_expired()
        if reverted and self._on_revert:
            self._on_revert(reverted)
        return reverted

    def start(self) -> None:
        if not self.running:
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _loop(self) -> None:
        while True:
            try:
                await self.tick()
            except Exception as exc:  # noqa: BLE001 - keep sweeping; report the failure
                self.errors.append(f"{type(exc).__name__}: {exc}")
            await asyncio.sleep(self._interval)
