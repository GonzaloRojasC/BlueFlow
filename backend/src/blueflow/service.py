"""Live service (T6.3): event stream, run requests and the UI approver over WebSocket.

``blueflow serve`` keeps one process alive: the expiry scheduler keeps
running between runs, every event goes to the JSONL audit log and to every
connected UI, and the UI can request a run or answer an approval.

The approval channel can let a containment run, so the server is guarded:

* it binds to loopback only (no authentication beyond being local);
* the WebSocket handshake must carry an allowed ``Origin`` (blocks
  cross-site WebSocket hijacking from any page open in the browser);
* client messages are small, strictly validated, and only two kinds exist;
* an approval answer is bound to the id of a pending request, counts once,
  and no answer in time is a no (``CallbackApprover`` timeout).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import uuid
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, field_validator
from websockets.asyncio.server import Server, ServerConnection, broadcast, serve
from websockets.exceptions import ConnectionClosed

from blueflow.events import Event, EventBus
from blueflow.chat import MAX_QUESTION_CHARS, ChatAgent
from blueflow.dashboard import DashboardFn
from blueflow.models import DEFAULT_MODEL, ModelName
from blueflow.reports import MAX_PATH_CHARS, ReportError, ReportStore
from blueflow.response import ApprovalDecision, ApprovalRequest

MAX_MESSAGE_BYTES = 4096
DEFAULT_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")

# (since_minutes, model); model is None when the client chose none: the service default applies.
RunFn = Callable[[int, str | None], Awaitable[Any]]


DASHBOARD_TIMEOUT_SECONDS = 10.0


def _utcnow() -> datetime:
    return datetime.now(UTC)


def check_host(host: str) -> None:
    """Refuse any bind address that is not loopback (the channel has no other authentication)."""
    if host == "localhost":
        return
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(f"{host!r} is not a loopback address") from None
    if not address.is_loopback:
        raise ValueError(f"{host!r} is not a loopback address; the service only listens locally")


# --- client messages -------------------------------------------------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class RunRequest(_Strict):
    type: Literal["run"]
    since_minutes: int = Field(ge=1, le=1440)
    model: ModelName | None = None


class ApprovalAnswer(_Strict):
    type: Literal["approval"]
    request_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    approved: bool


class ReportsRequest(_Strict):
    type: Literal["reports"]


class ReportRequest(_Strict):
    type: Literal["report"]
    path: str = Field(min_length=1, max_length=MAX_PATH_CHARS)


class DashboardRequest(_Strict):
    type: Literal["dashboard"]
    since_minutes: int = Field(default=60, ge=1, le=1440)


class ChatRequest(_Strict):
    type: Literal["chat"]
    message: str = Field(min_length=1, max_length=MAX_QUESTION_CHARS)
    model: ModelName | None = None
    # The id of a pending approval the operator clicked: only used to look the request up.
    approval_request_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")

    @field_validator("message")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("message is blank")
        return value


ClientMessage = TypeAdapter(
    Annotated[
        RunRequest | ApprovalAnswer | ReportsRequest | ReportRequest | ChatRequest | DashboardRequest,
        Field(discriminator="type"),
    ]
)


def _error(message: str) -> dict[str, str]:
    return {"type": "error", "error": message}


# --- approvals -------------------------------------------------------------------------


class UiApprovals:
    """Pending approval requests answered from the UI, each bound to its own id."""

    def __init__(self, bus: EventBus, clock: Callable[[], datetime] = _utcnow):
        self._bus = bus
        self._clock = clock
        self._pending: dict[str, asyncio.Future[bool]] = {}
        self._details: dict[str, dict[str, Any]] = {}

    def pending(self) -> list[str]:
        return list(self._pending)

    def describe(self, request_id: str) -> dict[str, Any] | None:
        """Read-only copy of a pending request (what the chat may explain); None once it is closed."""
        details = self._details.get(request_id)
        return None if details is None else dict(details)

    def describe_all(self) -> list[dict[str, Any]]:
        return [dict(d) for d in self._details.values()]

    async def ask(self, request: ApprovalRequest) -> ApprovalDecision:
        """Callback for ``CallbackApprover``: announce the request and wait for its answer."""
        request_id = uuid.uuid4().hex
        future: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        self._details[request_id] = {
            "request_id": request_id,
            "incident": request.incident,
            "action": request.decision.action.model_dump(),
            "reasons": list(request.decision.reasons),
        }
        self._bus.emit(
            "approval_requested",
            request_id=request_id,
            incident=request.incident,
            action=request.decision.action.model_dump(),
            reasons=list(request.decision.reasons),
        )
        approved = False
        try:
            approved = await future
            return ApprovalDecision(
                approved=approved,
                approver="ui",
                reason="approved in the UI" if approved else "denied in the UI",
                decided_at=self._clock(),
            )
        finally:
            self._pending.pop(request_id, None)
            self._details.pop(request_id, None)
            self._bus.emit("approval_closed", request_id=request_id, approved=approved)

    def answer(self, request_id: str, approved: bool) -> bool:
        future = self._pending.get(request_id)
        if future is None or future.done():
            return False
        future.set_result(approved)
        return True


# --- service ---------------------------------------------------------------------------


class BlueFlowService:
    def __init__(
        self,
        bus: EventBus,
        run: RunFn,
        approvals: UiApprovals,
        reports: ReportStore | None = None,
        chat: ChatAgent | None = None,
        dashboard: DashboardFn | None = None,
        dashboard_timeout: float = DASHBOARD_TIMEOUT_SECONDS,
    ):
        self.bus = bus
        self.approvals = approvals
        self._reports = reports
        self._chat = chat
        self._dashboard = dashboard
        self._dashboard_timeout = dashboard_timeout
        self._run = run
        self._task: asyncio.Task[None] | None = None
        self._chat_task: asyncio.Task[None] | None = None

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    @property
    def chatting(self) -> bool:
        return self._chat_task is not None and not self._chat_task.done()

    async def handle(self, raw: str | bytes) -> dict[str, Any]:
        if not isinstance(raw, str):
            return _error("only text messages are accepted")
        try:
            message = ClientMessage.validate_json(raw)
        except ValidationError as exc:
            return _error(f"invalid message: {exc.error_count()} problem(s)")
        if isinstance(message, RunRequest):
            if self.running:
                return _error("a run is already in progress")
            self._task = asyncio.create_task(self._guarded(message.since_minutes, message.model))
            return {"type": "ack", "run": "started"}
        if isinstance(message, ReportsRequest | ReportRequest):
            return await self._report_reply(message)
        if isinstance(message, ChatRequest):
            return self._start_chat(message)
        if isinstance(message, DashboardRequest):
            return await self._dashboard_reply(message)
        if not self.approvals.answer(message.request_id, message.approved):
            return _error("unknown or already answered approval request")
        return {"type": "ack", "request_id": message.request_id}

    async def _report_reply(self, message: ReportsRequest | ReportRequest) -> dict[str, Any]:
        if self._reports is None:
            return _error("reports are not available")
        if isinstance(message, ReportsRequest):
            return {"type": "reports", "items": await asyncio.to_thread(self._reports.list)}
        try:
            return {"type": "report", **await asyncio.to_thread(self._reports.read, message.path)}
        except ReportError as exc:
            return {"type": "report_error", "path": message.path, "error": str(exc)}

    async def _dashboard_reply(self, message: DashboardRequest) -> dict[str, Any]:
        if self._dashboard is None:
            return _error("dashboard is not available")
        # Messages of one connection are handled in turn, so a slow snapshot would hold up an
        # approval click on the same socket: it gets a deadline and fails with a plain message.
        try:
            data = await asyncio.wait_for(self._dashboard(message.since_minutes), timeout=self._dashboard_timeout)
        except TimeoutError:
            return {"type": "dashboard_error", "error": "the dashboard took too long"}
        except Exception:  # noqa: BLE001 - details may carry internals; the audit/stderr is not the UI
            return {"type": "dashboard_error", "error": "the dashboard could not be built"}
        return {"type": "dashboard", "data": data}

    def _start_chat(self, message: ChatRequest) -> dict[str, Any]:
        """Ask the read-only chat in the background: a slow answer must never delay an approval click."""
        if self._chat is None:
            return _error("chat is not available")
        if self.chatting:
            return _error("a chat answer is already in progress")
        referenced = None
        if message.approval_request_id is not None:
            referenced = self.approvals.describe(message.approval_request_id)
            if referenced is None:
                return _error("unknown or already answered approval request")
        chat_id = uuid.uuid4().hex
        model = message.model or DEFAULT_MODEL
        data: dict[str, Any] = {"chat_id": chat_id, "message": message.message, "model": model}
        if referenced is not None:
            action = referenced["action"]
            data["approval"] = {
                "action": action["action"],
                "target": action["target"],
                "ttl_minutes": action["ttl_minutes"],
                "incident": referenced["incident"],
            }
        self.bus.emit("chat_question", **data)
        self._chat_task = asyncio.create_task(self._answer(chat_id, message.message, model, referenced))
        return {"type": "ack", "chat": "started", "chat_id": chat_id}

    async def _answer(self, chat_id: str, question: str, model: str, referenced: dict[str, Any] | None) -> None:
        assert self._chat is not None
        try:
            answer = await self._chat.ask(
                question,
                model=model,
                events=self.bus.recent(),
                pending=self.approvals.describe_all(),
                referenced=referenced,
            )
            text, error, cost = answer.text, answer.error, answer.cost_usd
        except Exception as exc:  # noqa: BLE001 - the chat failing never takes the service down
            text, error, cost = "", f"{type(exc).__name__}: {exc}", None
        self.bus.emit("chat_answer", chat_id=chat_id, text=text, error=error, cost_usd=cost, model=model)

    async def wait_chat_idle(self) -> None:
        if self._chat_task is not None:
            await self._chat_task

    async def wait_idle(self) -> None:
        if self._task is not None:
            await self._task

    async def _guarded(self, since_minutes: int, model: str | None) -> None:
        try:
            await self._run(since_minutes, model)
        except Exception as exc:  # noqa: BLE001 - report it; the service stays up
            self.bus.emit("run_failed", error=f"{type(exc).__name__}: {exc}")


async def start_server(
    service: BlueFlowService,
    host: str,
    port: int,
    origins: Sequence[str] = DEFAULT_ORIGINS,
) -> Server:
    """WebSocket server: snapshot of recent events on connect, then every new event."""
    check_host(host)
    clients: set[ServerConnection] = set()

    def forward(event: Event) -> None:
        if clients:
            broadcast(clients, json.dumps({"type": "event", "event": event.as_dict()}, ensure_ascii=False))

    service.bus.subscribe(forward)

    async def handler(connection: ServerConnection) -> None:
        snapshot = json.dumps(
            {"type": "snapshot", "events": [e.as_dict() for e in service.bus.recent()]}, ensure_ascii=False
        )
        # No await between registering and sending: the snapshot frame is written before any
        # broadcast, so the client sees every event exactly once.
        clients.add(connection)
        try:
            await connection.send(snapshot)
            async for raw in connection:
                await connection.send(json.dumps(await service.handle(raw)))
        except ConnectionClosed:
            pass  # client went away or broke a limit (e.g. message too big): nothing to do
        finally:
            clients.discard(connection)

    return await serve(handler, host, port, origins=list(origins), max_size=MAX_MESSAGE_BYTES)
