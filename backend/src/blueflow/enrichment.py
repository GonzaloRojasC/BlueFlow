"""CVE enrichment: exploitation likelihood (FIRST EPSS) and known exploitation (CISA KEV).

Requirement R1 asks the response to weigh an asset's exposure. CVSS alone says
how bad a flaw could be; EPSS estimates how likely it is to be exploited in the
next 30 days, and KEV records that it already is. Only public CVE identifiers
leave the process.
"""

from __future__ import annotations

import re
from typing import Any

import httpx
from pydantic import BaseModel

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_BATCH = 50

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.ASCII)


class InvalidCveError(ValueError):
    pass


class EnrichmentUnavailableError(RuntimeError):
    """EPSS or KEV could not be reached or answered with an error."""


def validate_cve_id(value: str) -> str:
    """Normalize a CVE id; reject anything else before it reaches a URL."""
    cve = value.strip().upper()
    if not _CVE_ID.fullmatch(cve):
        raise InvalidCveError(f"not a CVE identifier: {value!r}")
    return cve


class KevEntry(BaseModel):
    vendor: str
    product: str
    name: str
    date_added: str
    due_date: str = ""
    ransomware: str = ""


class CveEnrichment(BaseModel):
    cve: str
    epss: float | None = None
    epss_percentile: float | None = None
    in_kev: bool = False
    kev: KevEntry | None = None


class CveEnricher:
    def __init__(self, transport: httpx.AsyncBaseTransport | None = None, timeout: float = 20.0):
        self._transport = transport
        self._timeout = timeout
        self._kev: dict[str, KevEntry] | None = None

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self._transport, timeout=self._timeout, follow_redirects=True)

    async def _kev_catalog(self) -> dict[str, KevEntry]:
        if self._kev is None:
            async with self._client() as client:
                response = await client.get(KEV_URL)
                response.raise_for_status()
            self._kev = {
                item["cveID"]: KevEntry(
                    vendor=item.get("vendorProject", ""),
                    product=item.get("product", ""),
                    name=item.get("vulnerabilityName", ""),
                    date_added=item.get("dateAdded", ""),
                    due_date=item.get("dueDate", ""),
                    ransomware=item.get("knownRansomwareCampaignUse", ""),
                )
                for item in response.json().get("vulnerabilities", [])
            }
        return self._kev

    async def _epss(self, cves: list[str]) -> dict[str, dict[str, Any]]:
        scores: dict[str, dict[str, Any]] = {}
        async with self._client() as client:
            for start in range(0, len(cves), EPSS_BATCH):
                batch = cves[start : start + EPSS_BATCH]
                response = await client.get(EPSS_URL, params={"cve": ",".join(batch)})
                response.raise_for_status()
                for row in response.json().get("data", []):
                    scores[row["cve"]] = row
        return scores

    async def enrich(self, cve_ids: list[str]) -> list[CveEnrichment]:
        cves = list(dict.fromkeys(validate_cve_id(cve) for cve in cve_ids))
        if not cves:
            return []
        try:
            kev = await self._kev_catalog()
            epss = await self._epss(cves)
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise EnrichmentUnavailableError(f"{type(exc).__name__}: {exc}") from exc
        results = []
        for cve in cves:
            row = epss.get(cve)
            results.append(
                CveEnrichment(
                    cve=cve,
                    epss=float(row["epss"]) if row else None,
                    epss_percentile=float(row["percentile"]) if row else None,
                    in_kev=cve in kev,
                    kev=kev.get(cve),
                )
            )
        return results
