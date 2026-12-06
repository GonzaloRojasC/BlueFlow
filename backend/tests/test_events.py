"""Event bus and JSONL audit log (T6.1: S7 R6 full record, S9 bounded untrusted text)."""

import json
from datetime import UTC, datetime

from blueflow.events import MAX_TEXT, AuditLog, EventBus

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def bus() -> EventBus:
    return EventBus(clock=lambda: NOW)


def test_events_are_numbered_in_order_and_carry_their_context():
    b = bus()
    first = b.emit("run_started", run_id="r1", since=30)
    second = b.emit("transition", run_id="r1", incident_id="i1", phase="03_triage", reason="detected")
    assert (first.seq, second.seq) == (1, 2)
    assert second.as_dict() == {
        "seq": 2,
        "at": NOW.isoformat(),
        "kind": "transition",
        "run_id": "r1",
        "incident_id": "i1",
        "phase": "03_triage",
        "data": {"reason": "detected"},
    }


def test_subscribers_receive_every_event():
    b = bus()
    seen = []
    b.subscribe(seen.append)
    b.emit("a")
    b.emit("b")
    assert [e.kind for e in seen] == ["a", "b"]


def test_unsubscribe_stops_delivery():
    b = bus()
    seen = []
    stop = b.subscribe(seen.append)
    b.emit("a")
    stop()
    b.emit("b")
    assert [e.kind for e in seen] == ["a"]


def test_a_failing_subscriber_does_not_block_the_others():
    b = bus()
    seen = []

    def broken(event):
        raise RuntimeError("sink down")

    b.subscribe(broken)
    b.subscribe(seen.append)
    b.emit("a")
    assert [e.kind for e in seen] == ["a"]
    assert b.subscriber_errors == 1


def test_recent_events_are_kept_for_late_viewers_and_bounded():
    b = bus()
    for i in range(EventBus.RECENT + 10):
        b.emit("tick", n=i)
    recent = b.recent()
    assert len(recent) == EventBus.RECENT
    assert recent[-1].data["n"] == EventBus.RECENT + 9


def test_payload_text_is_bounded():
    b = bus()
    event = b.emit("tool_result", content="x" * (MAX_TEXT * 3), nested={"items": ["y" * (MAX_TEXT + 1)] * 200})
    assert len(event.data["content"]) <= MAX_TEXT + 20
    assert event.data["content"].endswith("[truncated]")
    assert len(event.data["nested"]["items"]) <= EventBus.MAX_ITEMS + 1
    assert len(event.data["nested"]["items"][0]) <= MAX_TEXT + 20


def test_non_json_values_become_text():
    b = bus()
    event = b.emit("x", when=NOW, obj=object())
    json.dumps(event.as_dict())
    assert event.data["when"] == NOW.isoformat()


def test_deep_nesting_is_cut():
    deep: dict = {}
    node = deep
    for _ in range(50):
        node["k"] = {}
        node = node["k"]
    event = bus().emit("x", deep=deep)
    json.dumps(event.as_dict())


def test_audit_log_appends_one_json_line_per_event(tmp_path):
    path = tmp_path / "audit" / "events.jsonl"
    b = bus()
    b.subscribe(AuditLog(path))
    b.emit("run_started", run_id="r1")
    b.emit("transition", run_id="r1", reason="línea\nnueva </script>")
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    rows = [json.loads(line) for line in lines]
    assert [r["seq"] for r in rows] == [1, 2]
    assert rows[1]["data"]["reason"] == "línea\nnueva </script>"


def test_scope_fills_run_and_incident_context():
    b = bus()
    with b.scope(run_id="r1"):
        outer = b.emit("run_started")
        with b.scope(incident_id="i1"):
            inner = b.emit("transition")
        after = b.emit("run_finished")
    outside = b.emit("tick")
    assert (outer.run_id, outer.incident_id) == ("r1", None)
    assert (inner.run_id, inner.incident_id) == ("r1", "i1")
    assert (after.run_id, after.incident_id) == ("r1", None)
    assert (outside.run_id, outside.incident_id) == (None, None)


# --- T6 verifier probes (B1, A2, A4) ---


def test_text_that_is_not_valid_unicode_is_still_recorded(tmp_path):
    path = tmp_path / "events.jsonl"
    b = bus()
    b.subscribe(AuditLog(path))
    lone_surrogate = "a" + chr(0xD800) + "b"
    event = b.emit("tool_result", content=lone_surrogate, **{chr(0xDC00): "key"})
    assert b.subscriber_errors == 0
    assert len(path.read_text(encoding="utf-8").splitlines()) == 1
    json.dumps(event.as_dict()).encode("utf-8")
    event.data["content"].encode("utf-8")


def test_non_finite_numbers_become_text():
    event = bus().emit("x", a=float("nan"), b=float("inf"))
    json.dumps(event.as_dict(), allow_nan=False)


def test_a_value_that_cannot_be_shown_does_not_break_emit():
    class Broken:
        def __str__(self):
            raise RuntimeError("no")

    event = bus().emit("x", value=Broken())
    assert isinstance(event.data["value"], str)
