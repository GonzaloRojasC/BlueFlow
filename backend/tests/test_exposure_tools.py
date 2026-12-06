"""Vulnerability source and the read-only exposure MCP tools.

Indexer responses here are shaped after the real mapping of the
``wazuh-states-vulnerabilities-*`` index (Wazuh 4.14); EPSS and KEV answers are
the recorded fixtures.
"""

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from blueflow.enrichment import EPSS_URL, KEV_URL, CveEnricher
from blueflow.sources import IndexerSettings, IndexerVulnerabilitySource
from blueflow.tools.exposure import MAX_ENRICH, build_exposure_server, exposure_tools

FIXTURES = Path(__file__).parent / "fixtures" / "enrichment"
EPSS = json.loads((FIXTURES / "epss_response.json").read_text(encoding="utf-8"))
KEV = json.loads((FIXTURES / "kev_catalog_sample.json").read_text(encoding="utf-8"))
SETTINGS = IndexerSettings(url="https://indexer.test:9200", username="u", password="p")


def vuln_doc(cve: str, severity: str, score: float, package: str) -> dict:
    return {
        "agent": {"id": "002", "name": "victim"},
        "package": {"name": package, "version": "1.0"},
        "vulnerability": {
            "id": cve,
            "severity": severity,
            "score": {"base": score, "version": "3.1"},
            "detected_at": "2026-12-06T02:30:00.000Z",
            "published_at": "2024-07-01T00:00:00Z",
            "reference": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "description": "description from the vulnerability feed",
        },
    }


DOCS = [
    vuln_doc("CVE-2024-6387", "High", 8.1, "openssh-server"),
    vuln_doc("CVE-2021-44228", "Critical", 10.0, "liblog4j2-java"),
    vuln_doc("CVE-2023-48795", "Medium", 5.9, "openssh-client"),
]


class Recorder:
    def __init__(self) -> None:
        self.bodies: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith(EPSS_URL):
            return httpx.Response(200, json=EPSS)
        if url == KEV_URL:
            return httpx.Response(200, json=KEV)
        body = json.loads(request.content)
        self.bodies.append(body)
        filters = body["query"]["bool"]["filter"]
        severities = next((f["terms"]["vulnerability.severity"] for f in filters if "terms" in f), None)
        docs = [d for d in DOCS if severities is None or d["vulnerability"]["severity"] in severities]
        return httpx.Response(200, json={"hits": {"hits": [{"_source": d} for d in docs]}})


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def tools(recorder: Recorder) -> dict:
    transport = httpx.MockTransport(recorder)
    source = IndexerVulnerabilitySource(SETTINGS, transport=transport)
    enricher = CveEnricher(transport=transport)
    return {tool.name: tool for tool in exposure_tools(source, enricher)}


def call(tool, args: dict) -> tuple[dict, bool]:
    result = asyncio.run(tool.handler(args))
    return json.loads(result["content"][0]["text"]), result.get("is_error", False)


def test_exposes_three_read_only_tools(tools: dict):
    assert set(tools) == {"list_vulnerabilities", "enrich_cve", "asset_exposure"}
    assert all(tool.annotations.read_only_hint for tool in tools.values())


def test_list_vulnerabilities_sorted_by_score_and_filtered(tools: dict, recorder: Recorder):
    body, is_error = call(tools["list_vulnerabilities"], {"agent": "victim", "min_severity": "High"})
    assert not is_error
    assert [v["cve"] for v in body["vulnerabilities"]] == ["CVE-2021-44228", "CVE-2024-6387"]
    filters = recorder.bodies[-1]["query"]["bool"]["filter"]
    assert {"term": {"agent.name": "victim"}} in filters
    assert {"terms": {"vulnerability.severity": ["High", "Critical"]}} in filters


def test_list_vulnerabilities_rejects_unknown_severity(tools: dict):
    body, is_error = call(tools["list_vulnerabilities"], {"min_severity": "Apocalyptic"})
    assert is_error and "severity" in body["error"]


def test_enrich_cve_returns_epss_and_kev(tools: dict):
    body, is_error = call(tools["enrich_cve"], {"cve_ids": ["CVE-2021-44228", "CVE-2024-6387"]})
    assert not is_error
    by_cve = {item["cve"]: item for item in body["results"]}
    assert by_cve["CVE-2021-44228"]["in_kev"] is True
    assert by_cve["CVE-2024-6387"]["in_kev"] is False
    assert by_cve["CVE-2024-6387"]["epss"] > 0.9


def test_enrich_cve_validates_ids_and_caps_batch(tools: dict):
    body, is_error = call(tools["enrich_cve"], {"cve_ids": ["CVE-2021-44228; DROP"]})
    assert is_error and "CVE" in body["error"]
    many = [f"CVE-2024-{1000 + i}" for i in range(MAX_ENRICH + 5)]
    body, is_error = call(tools["enrich_cve"], {"cve_ids": many})
    assert is_error and str(MAX_ENRICH) in body["error"]


def test_asset_exposure_combines_inventory_epss_and_kev(tools: dict):
    body, is_error = call(tools["asset_exposure"], {"agent": "victim"})
    assert not is_error
    assert body["agent"] == "victim"
    assert body["by_severity"] == {"Critical": 1, "High": 1, "Medium": 1}
    assert body["kev_count"] == 1
    assert body["max_epss"] == pytest.approx(0.99999)
    assert body["top"][0]["cve"] == "CVE-2021-44228"
    assert body["top"][0]["in_kev"] is True


def test_asset_exposure_requires_agent(tools: dict):
    body, is_error = call(tools["asset_exposure"], {})
    assert is_error and "agent" in body["error"]


def test_builds_named_sdk_server(recorder: Recorder):
    transport = httpx.MockTransport(recorder)
    server = build_exposure_server(
        IndexerVulnerabilitySource(SETTINGS, transport=transport), CveEnricher(transport=transport)
    )
    assert (server["type"], server["name"]) == ("sdk", "exposure")


def failing_tools() -> dict:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).startswith(EPSS_URL):
            return httpx.Response(500)
        return Recorder()(request)

    transport = httpx.MockTransport(handler)
    source = IndexerVulnerabilitySource(SETTINGS, transport=transport)
    return {t.name: t for t in exposure_tools(source, CveEnricher(transport=transport))}


def test_enrichment_outage_is_a_tool_error_not_a_crash():
    tools = failing_tools()
    body, is_error = call(tools["enrich_cve"], {"cve_ids": ["CVE-2021-44228"]})
    assert is_error and "unavailable" in body["error"]
    body, is_error = call(tools["asset_exposure"], {"agent": "victim"})
    assert is_error and "unavailable" in body["error"]


def test_asset_exposure_labels_the_enriched_scope(tools: dict):
    body, _ = call(tools["asset_exposure"], {"agent": "victim"})
    assert "highest-CVSS" in body["signals_scope"]
