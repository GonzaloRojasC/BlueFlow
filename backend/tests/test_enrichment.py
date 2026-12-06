"""CVE enrichment with EPSS (FIRST) and the CISA KEV catalog, over recorded responses."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from blueflow.enrichment import (
    EPSS_URL,
    KEV_URL,
    CveEnricher,
    InvalidCveError,
    validate_cve_id,
)

FIXTURES = Path(__file__).parent / "fixtures" / "enrichment"
EPSS = json.loads((FIXTURES / "epss_response.json").read_text(encoding="utf-8"))
KEV = json.loads((FIXTURES / "kev_catalog_sample.json").read_text(encoding="utf-8"))


def recorded_transport(calls: list[httpx.Request]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if str(request.url).startswith(EPSS_URL):
            return httpx.Response(200, json=EPSS)
        if str(request.url) == KEV_URL:
            return httpx.Response(200, json=KEV)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


@pytest.fixture
def calls() -> list[httpx.Request]:
    return []


@pytest.fixture
def enricher(calls: list[httpx.Request]) -> CveEnricher:
    return CveEnricher(transport=recorded_transport(calls))


def test_enriches_kev_listed_cve(enricher: CveEnricher):
    [log4shell] = asyncio.run(enricher.enrich(["CVE-2021-44228"]))
    assert log4shell.cve == "CVE-2021-44228"
    assert log4shell.epss == pytest.approx(0.99999)
    assert log4shell.in_kev is True
    assert log4shell.kev is not None and log4shell.kev.date_added


def test_high_epss_without_kev_is_reported_separately(enricher: CveEnricher):
    [regresshion] = asyncio.run(enricher.enrich(["CVE-2024-6387"]))
    assert regresshion.epss == pytest.approx(0.99506)
    assert regresshion.epss_percentile == pytest.approx(0.99944)
    assert regresshion.in_kev is False and regresshion.kev is None


def test_unknown_cve_has_no_scores(enricher: CveEnricher):
    [unknown] = asyncio.run(enricher.enrich(["CVE-1999-0001"]))
    assert unknown.epss is None and unknown.in_kev is False


def test_batches_epss_lookups_and_caches_the_kev_catalog(enricher, calls):
    asyncio.run(enricher.enrich(["CVE-2021-44228", "CVE-2024-6387"]))
    asyncio.run(enricher.enrich(["CVE-2023-48795"]))
    kev_calls = [c for c in calls if str(c.url) == KEV_URL]
    epss_calls = [c for c in calls if str(c.url).startswith(EPSS_URL)]
    assert len(kev_calls) == 1
    assert len(epss_calls) == 2
    assert epss_calls[0].url.params["cve"] == "CVE-2021-44228,CVE-2024-6387"


@pytest.mark.parametrize("bad", ["CVE-21-1", "cve-2021-44228; rm -rf", "../etc", "", "CVE-2021-44228&x=1"])
def test_rejects_malformed_cve_ids(bad: str):
    with pytest.raises(InvalidCveError):
        validate_cve_id(bad)


def test_normalizes_case():
    assert validate_cve_id(" cve-2021-44228 ") == "CVE-2021-44228"


def test_rejects_non_ascii_digits():
    with pytest.raises(InvalidCveError):
        validate_cve_id("CVE-２０２４-12345")
