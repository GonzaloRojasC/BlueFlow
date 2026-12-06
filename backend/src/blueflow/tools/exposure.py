"""Read-only exposure tools: what is vulnerable on an asset and how likely it is to be exploited.

Requirement R1: the response must weigh the asset's exposure (CVE, EPSS, KEV).
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from claude_agent_sdk import McpSdkServerConfig, SdkMcpTool, create_sdk_mcp_server, tool

from blueflow.enrichment import CveEnricher, EnrichmentUnavailableError, InvalidCveError
from blueflow.sources import SEVERITIES, UnknownSeverityError, VulnerabilitySource
from blueflow.tools.results import READ_ONLY, bounded, error, ok, source_guard

SERVER_NAME = "exposure"
MAX_LIST_LIMIT = 50
MAX_ENRICH = 20
ASSET_SAMPLE = 200
TOP_EXPOSURES = 10

__all__ = ["MAX_ENRICH", "build_exposure_server", "exposure_tools"]


def exposure_tools(source: VulnerabilitySource, enricher: CveEnricher) -> list[SdkMcpTool[Any]]:
    @tool(
        "list_vulnerabilities",
        "List vulnerabilities Wazuh detected on monitored assets, highest CVSS first. "
        f"agent: asset name (optional). min_severity: one of {', '.join(SEVERITIES)}. "
        f"limit: at most {MAX_LIST_LIMIT}.",
        {
            "type": "object",
            "properties": {
                "agent": {"type": "string"},
                "min_severity": {"type": "string", "enum": list(SEVERITIES)},
                "limit": {"type": "integer", "minimum": 1},
            },
        },
        annotations=READ_ONLY,
    )
    @source_guard
    async def list_vulnerabilities(args: dict[str, Any]) -> dict[str, Any]:
        try:
            vulnerabilities = await source.search(
                agent=args.get("agent") or None,
                min_severity=args.get("min_severity") or None,
                limit=bounded(args.get("limit"), default=20, low=1, high=MAX_LIST_LIMIT),
            )
        except UnknownSeverityError as exc:
            return error(str(exc))
        return ok(
            {
                "count": len(vulnerabilities),
                "vulnerabilities": [v.model_dump(mode="json") for v in vulnerabilities],
            }
        )

    @tool(
        "enrich_cve",
        "Exploitation signals for CVE ids: EPSS probability and percentile (FIRST) and whether "
        f"the CVE is in the CISA Known Exploited Vulnerabilities catalog. At most {MAX_ENRICH} ids.",
        {
            "type": "object",
            "properties": {"cve_ids": {"type": "array", "items": {"type": "string"}}},
            "required": ["cve_ids"],
        },
        annotations=READ_ONLY,
    )
    async def enrich_cve(args: dict[str, Any]) -> dict[str, Any]:
        cve_ids = args.get("cve_ids") or []
        if not isinstance(cve_ids, list) or not cve_ids:
            return error("cve_ids must be a non-empty list of CVE identifiers")
        if len(cve_ids) > MAX_ENRICH:
            return error(f"at most {MAX_ENRICH} CVE identifiers per call")
        try:
            results = await enricher.enrich([str(cve) for cve in cve_ids])
        except InvalidCveError as exc:
            return error(f"invalid CVE identifier: {exc}")
        except EnrichmentUnavailableError as exc:
            return error(f"enrichment unavailable: {exc}")
        return ok({"results": [r.model_dump(mode="json") for r in results]})

    @tool(
        "asset_exposure",
        "Exposure profile of one asset: vulnerability counts by severity plus EPSS and KEV signals "
        "for its highest-scored CVEs. Use it to weigh how urgent a response on that asset is.",
        {
            "type": "object",
            "properties": {"agent": {"type": "string"}},
            "required": ["agent"],
        },
        annotations=READ_ONLY,
    )
    @source_guard
    async def asset_exposure(args: dict[str, Any]) -> dict[str, Any]:
        agent = str(args.get("agent") or "").strip()
        if not agent:
            return error("agent is required")
        vulnerabilities = await source.search(agent=agent, limit=ASSET_SAMPLE)
        by_cve = {v.cve: v for v in vulnerabilities}
        try:
            enriched = await enricher.enrich(list(by_cve)[:MAX_ENRICH]) if by_cve else []
        except EnrichmentUnavailableError as exc:
            return error(f"enrichment unavailable: {exc}")
        ranked = sorted(
            enriched,
            key=lambda e: (e.in_kev, e.epss or 0.0, by_cve[e.cve].cvss or 0.0),
            reverse=True,
        )
        return ok(
            {
                "agent": agent,
                "total": len(vulnerabilities),
                "sample_truncated": len(vulnerabilities) == ASSET_SAMPLE,
                "by_severity": dict(Counter(v.severity for v in vulnerabilities)),
                "enriched": len(enriched),
                "signals_scope": (
                    f"kev_count, max_epss and top cover the {len(enriched)} highest-CVSS distinct "
                    f"CVEs (at most {MAX_ENRICH}), not every vulnerability"
                ),
                "kev_count": sum(e.in_kev for e in enriched),
                "max_epss": max((e.epss for e in enriched if e.epss is not None), default=None),
                "top": [
                    {
                        "cve": e.cve,
                        "package": by_cve[e.cve].package,
                        "severity": by_cve[e.cve].severity,
                        "cvss": by_cve[e.cve].cvss,
                        "epss": e.epss,
                        "in_kev": e.in_kev,
                    }
                    for e in ranked[:TOP_EXPOSURES]
                ],
            }
        )

    return [list_vulnerabilities, enrich_cve, asset_exposure]


def build_exposure_server(source: VulnerabilitySource, enricher: CveEnricher) -> McpSdkServerConfig:
    return create_sdk_mcp_server(name=SERVER_NAME, tools=exposure_tools(source, enricher))
