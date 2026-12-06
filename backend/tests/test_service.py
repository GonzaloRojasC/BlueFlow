"""Live service (T6.3): WebSocket event stream, run requests and the UI approver (S5, R4, S9).

Uses a real local WebSocket server on an ephemeral port; no LLM, no lab.
"""

import asyncio
import json

import pytest
from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

from blueflow.events import EventBus
from blueflow.phases import ProposedAction
from blueflow.response import ApprovalRequest, CallbackApprover, PolicyDecision
from blueflow.service import BlueFlowService, UiApprovals, check_host, start_server

ORIGIN = "http://localhost:5173"


def request() -> ApprovalRequest:
    action = ProposedAction(action="isolate_host", target="victim", ttl_minutes=30, justification="j")
    return ApprovalRequest(incident="SSH brute force", decision=PolicyDecision(action, "needs_approval", ("isolate",)))


def service(run=None, timeout=5.0):
    bus = EventBus()
    approvals = UiApprovals(bus)

    async def default_run(since_minutes, model=None):
        bus.emit("run_started", since_minutes=since_minutes)

    svc = BlueFlowService(bus, run=run or default_run, approvals=approvals)
    return bus, approvals, svc, CallbackApprover(approvals.ask, timeout_seconds=timeout)


def events(bus, kind):
    return [e for e in bus.recent() if e.kind == kind]


# --- UI approvals ----------------------------------------------------------------------


def test_an_approval_request_is_announced_and_bound_to_its_id():
    bus, approvals, svc, approver = service()

    async def scenario():
        pending = asyncio.create_task(approver.decide(request()))
        await asyncio.sleep(0.01)
        (announced,) = events(bus, "approval_requested")
        rid = announced.data["request_id"]
        assert announced.data["action"]["action"] == "isolate_host"
        assert announced.data["incident"] == "SSH brute force"
        reply = await svc.handle(json.dumps({"type": "approval", "request_id": rid, "approved": True}))
        assert reply == {"type": "ack", "request_id": rid}
        return await pending

    decision = asyncio.run(scenario())
    assert decision.approved is True and decision.approver == "ui"
    assert events(bus, "approval_closed")[0].data["approved"] is True


def test_an_answer_for_an_unknown_request_is_refused():
    _, _, svc, _ = service()
    reply = asyncio.run(svc.handle(json.dumps({"type": "approval", "request_id": "0" * 32, "approved": True})))
    assert reply["type"] == "error" and "unknown" in reply["error"]


def test_a_second_answer_cannot_change_the_first():
    bus, approvals, svc, approver = service()

    async def scenario():
        pending = asyncio.create_task(approver.decide(request()))
        await asyncio.sleep(0.01)
        rid = events(bus, "approval_requested")[0].data["request_id"]
        await svc.handle(json.dumps({"type": "approval", "request_id": rid, "approved": False}))
        second = await svc.handle(json.dumps({"type": "approval", "request_id": rid, "approved": True}))
        return await pending, second

    decision, second = asyncio.run(scenario())
    assert decision.approved is False
    assert second["type"] == "error"


def test_no_answer_in_time_is_a_no_and_the_request_is_closed():
    bus, approvals, svc, approver = service(timeout=0.05)
    decision = asyncio.run(approver.decide(request()))
    assert decision.approved is False
    assert approvals.pending() == []
    assert events(bus, "approval_closed")[0].data["approved"] is False


# --- client messages -------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        json.dumps({"type": "shell", "cmd": "rm -rf /"}),
        json.dumps({"type": "run", "since_minutes": 0}),
        json.dumps({"type": "run", "since_minutes": "30"}),
        json.dumps({"type": "approval", "request_id": "abc", "approved": True}),
        json.dumps({"type": "approval", "request_id": "0" * 32, "approved": "yes"}),
        json.dumps({"type": "run", "since_minutes": 30, "extra": 1}),
        json.dumps([1, 2]),
    ],
)
def test_malformed_messages_are_refused(raw):
    _, _, svc, _ = service()
    reply = asyncio.run(svc.handle(raw))
    assert reply["type"] == "error"


def test_a_run_request_starts_one_run_at_a_time():
    started = asyncio.Event()
    release = asyncio.Event()
    calls = []

    async def slow_run(since_minutes, model=None):
        calls.append(since_minutes)
        started.set()
        await release.wait()

    _, _, svc, _ = service(run=slow_run)

    async def scenario():
        first = await svc.handle(json.dumps({"type": "run", "since_minutes": 15}))
        await started.wait()
        second = await svc.handle(json.dumps({"type": "run", "since_minutes": 15}))
        release.set()
        await svc.wait_idle()
        third = await svc.handle(json.dumps({"type": "run", "since_minutes": 5}))
        await svc.wait_idle()
        return first, second, third

    first, second, third = asyncio.run(scenario())
    assert first == {"type": "ack", "run": "started"}
    assert second["type"] == "error" and "in progress" in second["error"]
    assert third == {"type": "ack", "run": "started"}
    assert calls == [15, 5]


def test_a_failing_run_is_reported_as_an_event():
    async def broken(since_minutes, model=None):
        raise RuntimeError("indexer down")

    bus, _, svc, _ = service(run=broken)

    async def scenario():
        await svc.handle(json.dumps({"type": "run", "since_minutes": 5}))
        await svc.wait_idle()

    asyncio.run(scenario())
    (failed,) = events(bus, "run_failed")
    assert "indexer down" in failed.data["error"]


# --- host binding ----------------------------------------------------------------------


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_loopback_hosts_are_accepted(host):
    check_host(host)


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "::", "example.com"])
def test_other_hosts_are_refused(host):
    with pytest.raises(ValueError):
        check_host(host)


# --- WebSocket server ------------------------------------------------------------------


def test_a_client_gets_a_snapshot_then_live_events_and_can_request_a_run():
    bus, _, svc, _ = service()
    bus.emit("earlier", n=1)

    async def scenario():
        server = await start_server(svc, "127.0.0.1", 0, origins=[ORIGIN])
        port = server.sockets[0].getsockname()[1]
        try:
            async with connect(f"ws://127.0.0.1:{port}", origin=ORIGIN) as ws:
                snapshot = json.loads(await ws.recv())
                await ws.send(json.dumps({"type": "run", "since_minutes": 7}))
                got = [json.loads(await ws.recv()) for _ in range(2)]
                await svc.wait_idle()
        finally:
            server.close()
            await server.wait_closed()
        return snapshot, got

    snapshot, got = asyncio.run(scenario())
    assert snapshot["type"] == "snapshot" and [e["kind"] for e in snapshot["events"]] == ["earlier"]
    kinds = {m.get("type"): m for m in got}
    assert kinds["ack"] == {"type": "ack", "run": "started"}
    assert kinds["event"]["event"]["kind"] == "run_started"
    assert kinds["event"]["event"]["data"] == {"since_minutes": 7}


@pytest.mark.parametrize("origin", ["http://evil.example", None])
def test_cross_site_or_originless_handshakes_are_refused(origin):
    _, _, svc, _ = service()

    async def scenario():
        server = await start_server(svc, "127.0.0.1", 0, origins=[ORIGIN])
        port = server.sockets[0].getsockname()[1]
        try:
            with pytest.raises(InvalidStatus):
                async with connect(f"ws://127.0.0.1:{port}", origin=origin):
                    pass
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_oversized_messages_close_the_connection():
    _, _, svc, _ = service()

    async def scenario():
        server = await start_server(svc, "127.0.0.1", 0, origins=[ORIGIN])
        port = server.sockets[0].getsockname()[1]
        try:
            async with connect(f"ws://127.0.0.1:{port}", origin=ORIGIN) as ws:
                await ws.recv()  # snapshot
                await ws.send("x" * 100_000)
                await asyncio.wait_for(ws.wait_closed(), timeout=2)
                return ws.close_code
        finally:
            server.close()
            await server.wait_closed()

    assert asyncio.run(scenario()) == 1009


def test_a_client_connecting_after_odd_text_still_gets_its_snapshot():
    bus, _, svc, _ = service()
    bus.emit("tool_result", content="a" + chr(0xD800) + "b")

    async def scenario():
        server = await start_server(svc, "127.0.0.1", 0, origins=[ORIGIN])
        port = server.sockets[0].getsockname()[1]
        try:
            async with connect(f"ws://127.0.0.1:{port}", origin=ORIGIN) as ws:
                return json.loads(await ws.recv())
        finally:
            server.close()
            await server.wait_closed()

    snapshot = asyncio.run(scenario())
    assert [e["kind"] for e in snapshot["events"]] == ["tool_result"]
