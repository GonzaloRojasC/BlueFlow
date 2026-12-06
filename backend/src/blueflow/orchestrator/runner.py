"""Phase runner: one SDK query per phase, with validated output (S1, R2, S9).

Runs a ``PhaseAgent`` as its own ``query()``, keeps the final
``ResultMessage`` and validates its ``structured_output`` against the agent's
output model. Any failure (SDK error, max turns, invalid or missing output) is
returned as an error, never raised, so the orchestrator decides what follows.
Turns, cost and permission denials are recorded for token control and audit.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ResultMessage,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
)
from claude_agent_sdk import query as sdk_query
from pydantic import BaseModel

from blueflow.events import EventBus
from blueflow.phases import PhaseOutputError, parse_phase_output
from blueflow.phases.agents import PhaseAgent

QueryFn = Callable[..., AsyncIterator[Any]]
Observer = Callable[[str, Any], None]


def _result_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
    return "" if content is None else str(content)


def sdk_observer(bus: EventBus) -> Observer:
    """Observer that turns SDK messages into ``agent_text``/``tool_call``/``tool_result`` events (T6.2)."""

    def observe(agent: str, message: Any) -> None:
        if isinstance(message, AssistantMessage):
            for block in message.content:
                if isinstance(block, TextBlock) and block.text.strip():
                    bus.emit("agent_text", agent=agent, text=block.text)
                elif isinstance(block, ToolUseBlock):
                    parts = block.name.split("__")
                    server, name = (parts[1], "__".join(parts[2:])) if len(parts) >= 3 and parts[0] == "mcp" else (None, block.name)
                    bus.emit(
                        "tool_call",
                        agent=agent,
                        tool_use_id=block.id,
                        tool=block.name,
                        server=server,
                        name=name,
                        input=block.input,
                    )
        elif isinstance(message, UserMessage) and isinstance(message.content, list):
            for block in message.content:
                if isinstance(block, ToolResultBlock):
                    bus.emit(
                        "tool_result",
                        agent=agent,
                        tool_use_id=block.tool_use_id,
                        content=_result_text(block.content),
                        is_error=bool(block.is_error),
                    )

    return observe


@dataclass(frozen=True)
class PhaseRun:
    phase: str
    output: BaseModel | None = None
    error: str | None = None
    turns: int = 0
    cost_usd: float | None = None
    denials: int = 0
    duration_ms: int = 0

    @property
    def ok(self) -> bool:
        return self.output is not None and self.error is None


class PhaseRunner:
    def __init__(
        self,
        mcp_servers: Mapping[str, Any],
        query: QueryFn = sdk_query,
        model: str | None = None,
        on_message: Observer | None = None,
    ):
        self._servers = mcp_servers
        self._query = query
        self._model = model
        self._on_message = on_message

    @property
    def model(self) -> str | None:
        return self._model

    def options(self, agent: PhaseAgent) -> ClaudeAgentOptions:
        return agent.options(self._servers, **({"model": self._model} if self._model else {}))

    async def run(self, agent: PhaseAgent, task: str) -> PhaseRun:
        result: ResultMessage | None = None
        try:
            async for message in self._query(prompt=task, options=self.options(agent)):
                if self._on_message:
                    try:
                        self._on_message(agent.phase, message)
                    except Exception:  # noqa: BLE001 - an observer must never break a phase
                        pass
                if isinstance(message, ResultMessage):
                    result = message
        except Exception as exc:  # noqa: BLE001 - SDK or CLI failure is a failed phase
            return PhaseRun(agent.phase, error=f"{agent.phase} run failed: {type(exc).__name__}: {exc}")
        if result is None:
            return PhaseRun(agent.phase, error=f"{agent.phase} run ended with no result message")

        usage = {
            "turns": result.num_turns,
            "cost_usd": result.total_cost_usd,
            "denials": len(result.permission_denials or []),
            "duration_ms": result.duration_ms,
        }
        if result.is_error or result.subtype != "success":
            details = "; ".join(result.errors or []) or result.subtype
            return PhaseRun(agent.phase, error=f"{agent.phase} run failed ({result.subtype}): {details}", **usage)
        try:
            output = parse_phase_output(agent.output_model, result.structured_output)
        except PhaseOutputError as exc:
            return PhaseRun(agent.phase, error=str(exc), **usage)
        return PhaseRun(agent.phase, output=output, **usage)
