"""An indexer outage reaches the agent as a tool error, not as an exception (T2 advisories R4-002, R4-005)."""

import asyncio
import json

import httpx
import pytest

from blueflow.enrichment import CveEnricher
from blueflow.sources import (
    IndexerAlertSource,
    IndexerSettings,
    IndexerVulnerabilitySource,
    SourceUnavailableError,
)
from blueflow.tools.detection import detection_tools
from blueflow.tools.exposure import exposure_tools

SETTINGS = IndexerSettings(url="https://127.0.0.1:9200", username="u", password="p")


def refuse(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("connection refused", request=request)


def answer_500(request: httpx.Request) -> httpx.Response:
    return httpx.Response(500, text="boom")


def answer_garbage(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"unexpected": True})


FAILURES = [refuse, answer_500, answer_garbage]


@pytest.mark.parametrize("failure", FAILURES)
def test_indexer_failures_become_source_unavailable(failure):
    source = IndexerAlertSource(SETTINGS, transport=httpx.MockTransport(failure))
    with pytest.raises(SourceUnavailableError):
        asyncio.run(source.search(limit=5))


def all_tools(failure) -> dict:
    transport = httpx.MockTransport(failure)
    tools = detection_tools(IndexerAlertSource(SETTINGS, transport=transport))
    tools += exposure_tools(IndexerVulnerabilitySource(SETTINGS, transport=transport), CveEnricher())
    return {t.name: t for t in tools}


CALLS = [
    ("list_alerts", {}),
    ("get_alert", {"alert_id": "1"}),
    ("summarize_alerts", {}),
    ("list_vulnerabilities", {}),
    ("asset_exposure", {"agent": "victim"}),
]


@pytest.mark.parametrize("failure", FAILURES)
@pytest.mark.parametrize(("name", "args"), CALLS)
def test_tools_report_outage_as_tool_error(failure, name: str, args: dict):
    result = asyncio.run(all_tools(failure)[name].handler(args))
    assert result.get("is_error") is True
    assert "source unavailable" in json.loads(result["content"][0]["text"])["error"]
