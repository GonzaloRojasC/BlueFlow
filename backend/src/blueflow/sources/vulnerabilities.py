"""Vulnerabilities detected by Wazuh on monitored assets (read-only)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol

import httpx
from pydantic import BaseModel

from blueflow.sources.indexer import IndexerClient, IndexerSettings

VULNERABILITIES_INDEX = "wazuh-states-vulnerabilities-*"
SEVERITIES = ("Low", "Medium", "High", "Critical")


class UnknownSeverityError(ValueError):
    pass


def severities_at_least(minimum: str | None) -> list[str] | None:
    if minimum is None:
        return None
    normalized = minimum.strip().capitalize()
    if normalized not in SEVERITIES:
        raise UnknownSeverityError(f"unknown severity {minimum!r}; use one of {', '.join(SEVERITIES)}")
    return list(SEVERITIES[SEVERITIES.index(normalized) :])


class Vulnerability(BaseModel):
    cve: str
    severity: str
    cvss: float | None = None
    package: str
    package_version: str = ""
    agent: str
    detected_at: datetime | None = None
    published_at: datetime | None = None
    reference: str = ""

    @classmethod
    def from_wazuh(cls, source: dict[str, Any]) -> Vulnerability:
        vuln = source.get("vulnerability", {})
        package = source.get("package", {})
        return cls(
            cve=vuln.get("id", ""),
            severity=vuln.get("severity", ""),
            cvss=vuln.get("score", {}).get("base"),
            package=package.get("name", ""),
            package_version=package.get("version", ""),
            agent=source.get("agent", {}).get("name", ""),
            detected_at=vuln.get("detected_at"),
            published_at=vuln.get("published_at"),
            reference=vuln.get("reference", ""),
        )


class VulnerabilitySource(Protocol):
    async def search(
        self, *, agent: str | None = None, min_severity: str | None = None, limit: int = 20
    ) -> list[Vulnerability]:
        """Vulnerabilities matching the filters, highest CVSS first."""
        ...


class IndexerVulnerabilitySource:
    def __init__(self, settings: IndexerSettings, transport: httpx.AsyncBaseTransport | None = None):
        self._client = IndexerClient(settings, transport)

    async def search(
        self, *, agent: str | None = None, min_severity: str | None = None, limit: int = 20
    ) -> list[Vulnerability]:
        filters: list[dict[str, Any]] = []
        if agent is not None:
            filters.append({"term": {"agent.name": agent}})
        allowed = severities_at_least(min_severity)
        if allowed is not None:
            filters.append({"terms": {"vulnerability.severity": allowed}})
        hits = await self._client.search(
            VULNERABILITIES_INDEX,
            {
                "size": limit,
                "sort": [{"vulnerability.score.base": {"order": "desc", "missing": "_last"}}],
                "query": {"bool": {"filter": filters}},
            },
        )
        vulnerabilities = [Vulnerability.from_wazuh(hit) for hit in hits]
        # Sort again locally so every source honours the same order.
        return sorted(vulnerabilities, key=lambda v: v.cvss if v.cvss is not None else -1, reverse=True)
