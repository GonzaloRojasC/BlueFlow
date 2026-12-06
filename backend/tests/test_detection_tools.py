"""Read-only detection MCP tools over recorded lab alerts."""

import asyncio
import json
from datetime import timedelta
from pathlib import Path

import pytest

from blueflow.sources import FixtureAlertSource
from blueflow.tools.detection import (
    MAX_LIST_LIMIT,
    UNTRUSTED_NOTICE,
    build_detection_server,
    detection_tools,
)

FIXTURES = Path(__file__).parent / "fixtures" / "wazuh"


@pytest.fixture(scope="module")
def source() -> FixtureAlertSource:
    return FixtureAlertSource(FIXTURES)


@pytest.fixture(scope="module")
def tools(source: FixtureAlertSource) -> dict:
    newest = asyncio.run(source.search(limit=1))[0].timestamp
    clock = lambda: newest + timedelta(minutes=1)  # noqa: E731 - fixed "now" for recorded data
    return {tool.name: tool for tool in detection_tools(source, clock=clock)}


def call(tool, args: dict) -> tuple[dict, bool]:
    result = asyncio.run(tool.handler(args))
    return json.loads(result["content"][0]["text"]), result.get("is_error", False)


def test_exposes_three_read_only_tools(tools: dict):
    assert set(tools) == {"list_alerts", "get_alert", "summarize_alerts"}
    assert all(tool.annotations.read_only_hint for tool in tools.values())


def test_list_alerts_returns_compact_alerts_without_untrusted_text(tools: dict):
    body, is_error = call(tools["list_alerts"], {"since_minutes": 60, "min_level": 10, "limit": 10})
    assert not is_error
    assert body["count"] == len(body["alerts"]) > 0
    assert all(alert["level"] >= 10 for alert in body["alerts"])
    assert all("untrusted" not in alert for alert in body["alerts"])


class SpySource:
    """Records the limit the tool asks for (the fixtures hold fewer alerts than the cap)."""

    def __init__(self) -> None:
        self.limits: list[int] = []

    async def search(self, *, limit: int, **_) -> list:
        self.limits.append(limit)
        return []

    async def get(self, alert_id: str):
        return None


@pytest.mark.parametrize(("requested", "expected"), [(10_000, MAX_LIST_LIMIT), (0, 1), (-3, 1), (7, 7)])
def test_list_alerts_caps_the_limit(requested: int, expected: int):
    spy = SpySource()
    tool = {t.name: t for t in detection_tools(spy)}["list_alerts"]
    _, is_error = call(tool, {"since_minutes": 600, "limit": requested})
    assert not is_error
    assert spy.limits == [expected]


def test_list_alerts_respects_the_time_window(tools: dict):
    body, _ = call(tools["list_alerts"], {"since_minutes": 0, "limit": 50})
    assert body["count"] == 0


def test_get_alert_separates_untrusted_evidence(tools: dict, source: FixtureAlertSource):
    web = next(a for a in asyncio.run(source.search(limit=100)) if a.rule_id == "31104")
    body, is_error = call(tools["get_alert"], {"alert_id": web.id})
    assert not is_error
    assert body["alert"]["rule_id"] == "31104"
    assert body["untrusted_evidence"]["notice"] == UNTRUSTED_NOTICE
    assert body["untrusted_evidence"]["url"] == "/../../etc/passwd"


def test_get_alert_reports_unknown_id_as_error(tools: dict):
    body, is_error = call(tools["get_alert"], {"alert_id": "does-not-exist"})
    assert is_error
    assert "not found" in body["error"]


def test_summarize_alerts_aggregates_by_rule_and_source(tools: dict):
    body, _ = call(tools["summarize_alerts"], {"since_minutes": 600})
    rules = {rule["rule_id"]: rule for rule in body["by_rule"]}
    assert rules["5763"]["max_level"] == 10
    assert body["top_src_ips"][0] == {"src_ip": "172.30.0.2", "count": body["top_src_ips"][0]["count"]}
    assert body["total"] >= sum(rule["count"] for rule in body["by_rule"][:1])
    assert body["max_level"] == 10


def test_builds_named_sdk_server(source: FixtureAlertSource):
    server = build_detection_server(source)
    assert server["type"] == "sdk"
    assert server["name"] == "detection"
