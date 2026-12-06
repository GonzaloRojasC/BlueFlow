"""Dashboard snapshot (UI v2 T5, S13): read-only aggregates for the operator's second window.

It only reads: recent alerts and vulnerabilities from the same sources the agents use, and the
containments in force. Everything it returns is plain JSON. Text that came from logs (rule
descriptions, package names) is already sanitized by the source models and the UI shows it as
text. One failing source never hides the others: its section comes back empty with a generic
error note (no exception text, which could carry internals).
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Protocol

from blueflow.alerts import Alert
from blueflow.enrichment import CveEnrichment, InvalidCveError, validate_cve_id
from blueflow.sources.alert_sources import AlertSource
from blueflow.sources.vulnerabilities import Vulnerability, VulnerabilitySource

if TYPE_CHECKING:
    from blueflow.response.containment import Containment

MAX_ALERTS = 500
MAX_VULNERABILITIES = 200
TOP = 8
TOP_LINKS = 12
TOP_CVES = 10
MAX_HOSTS = 12

# Closed table: a port without an entry is shown as a bare port, never guessed.
SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    8080: "http-alt",
    9200: "opensearch",
}

SEVERITIES = ("critical", "high", "medium", "low")
_TEXT = 120


class Enricher(Protocol):
    async def enrich(self, cve_ids: list[str]) -> list[CveEnrichment]: ...


def _clip(text: str, limit: int = _TEXT) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _level_bucket(level: int) -> str:
    """Wazuh ranges: 0-6 low, 7-11 medium, 12-15 high."""
    return "low" if level <= 6 else "medium" if level <= 11 else "high"


def _ranked(counter: Counter[Any], limit: int) -> list[tuple[Any, int]]:
    """Highest count first; ties in a stable order so the snapshot is deterministic."""
    return sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))[:limit]


def _alert_section(alerts: list[Alert]) -> dict[str, Any]:
    levels = Counter(_level_bucket(a.level) for a in alerts)
    rules: dict[str, dict[str, Any]] = {}
    for a in alerts:
        row = rules.setdefault(a.rule_id, {"rule_id": a.rule_id, "description": _clip(a.description), "level": a.level, "count": 0})
        row["count"] += 1
    by_rule = sorted(rules.values(), key=lambda r: (-r["count"], -r["level"], r["rule_id"]))[:TOP]
    sources = Counter(a.src_ip for a in alerts if a.src_ip)
    agents = Counter(a.agent for a in alerts if a.agent)
    ports = Counter(a.dest_port for a in alerts if a.dest_port)
    return {
        "total": len(alerts),
        "truncated": len(alerts) >= MAX_ALERTS,
        "by_level": {name: levels.get(name, 0) for name in ("low", "medium", "high")},
        "by_rule": by_rule,
        "by_source": [{"src_ip": ip, "count": n} for ip, n in _ranked(sources, TOP)],
        "by_agent": [{"agent": _clip(agent), "count": n} for agent, n in _ranked(agents, TOP)],
        "ports": [{"port": port, "service": SERVICES.get(port), "count": n} for port, n in _ranked(ports, TOP)],
    }


class _Network:
    """Hosts and links found in the data: Wazuh agents by name, any other address by itself.

    Nothing is predefined. An address that is some agent's IP is that agent; any other address
    is "internal" or "external" by its range.
    """

    def __init__(self, alerts: list[Alert], vulns: list[Vulnerability]):
        self._ip_to_agent = {a.agent_ip: _clip(a.agent, 64) for a in alerts if a.agent and a.agent_ip}
        self.hosts: dict[str, dict[str, Any]] = {}
        for a in alerts:
            if a.agent:
                self._host(_clip(a.agent, 64), a.agent_ip, monitored=True)["alerts"] += 1
            if a.src_ip:
                self._host(self.key(a.src_ip))["as_source"] += 1
            if a.dest_ip:
                self._host(self.key(a.dest_ip))
        for v in vulns:
            if v.agent:
                self._host(_clip(v.agent, 64), None, monitored=True)["vulnerabilities"] += 1

    def key(self, ip: str) -> str:
        return self._ip_to_agent.get(ip, ip)

    def _host(self, name: str, ip: str | None = None, monitored: bool = False) -> dict[str, Any]:
        host = self.hosts.get(name)
        if host is None:
            address = ip if monitored else ip or name
            role = "monitored" if monitored else _range_role(name)
            host = self.hosts[name] = {"name": name, "ip": address, "role": role, "alerts": 0, "as_source": 0, "vulnerabilities": 0}
        elif monitored:
            host["role"] = "monitored"
            host["ip"] = host["ip"] or ip
        return host

    def ranked(self) -> tuple[list[dict[str, Any]], int]:
        """The busiest hosts, most active first; the rest are only counted."""
        ordered = sorted(
            self.hosts.values(),
            key=lambda h: (-(h["alerts"] + h["as_source"] + h["vulnerabilities"]), h["name"]),
        )
        return ordered[:MAX_HOSTS], max(0, len(ordered) - MAX_HOSTS)

    def links(self, alerts: list[Alert], kept: set[str]) -> list[dict[str, Any]]:
        counts: Counter[tuple[str, str, int | None]] = Counter()
        for a in alerts:
            target = self.key(a.dest_ip) if a.dest_ip else _clip(a.agent, 64) if a.agent else None
            if a.src_ip and target:
                source = self.key(a.src_ip)
                if source in kept and target in kept:
                    counts[(source, target, a.dest_port)] += 1
        ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0][0], item[0][1], item[0][2] or 0))[:TOP_LINKS]
        return [
            {"source": src, "target": dst, "port": port, "service": SERVICES.get(port) if port else None, "count": n}
            for (src, dst, port), n in ranked
        ]


def _range_role(address: str) -> str:
    try:
        return "internal" if ipaddress.ip_address(address).is_private else "external"
    except ValueError:
        return "external"


async def _vulnerability_section(vulns: list[Vulnerability], enricher: Enricher) -> dict[str, Any]:
    ordered = sorted(vulns, key=lambda v: v.cvss if v.cvss is not None else -1, reverse=True)
    severities = Counter(v.severity.lower() for v in vulns)
    top = ordered[:TOP_CVES]
    ids: list[str] = []
    for v in top:
        try:
            cve = validate_cve_id(v.cve)
        except InvalidCveError:
            continue
        if cve not in ids:
            ids.append(cve)
    enrichment = "ok"
    rows: dict[str, CveEnrichment] = {}
    if ids:
        try:
            rows = {row.cve: row for row in await enricher.enrich(ids)}
        except Exception:  # noqa: BLE001 - EPSS/KEV are a bonus: show the list without them
            enrichment = "unavailable"
    items = []
    for v in top:
        row = rows.get(v.cve)
        items.append(
            {
                "cve": _clip(v.cve, 40),
                "severity": _clip(v.severity, 20),
                "cvss": v.cvss,
                "agent": _clip(v.agent, 64),
                "package": _clip(v.package, 80),
                "epss": row.epss if row else None,
                "in_kev": bool(row and row.in_kev),
            }
        )
    epss = [i["epss"] for i in items if i["epss"] is not None]
    return {
        "total": len(vulns),
        "by_severity": {name: severities.get(name, 0) for name in SEVERITIES},
        "top": items,
        "kev_count": sum(1 for i in items if i["in_kev"]),
        "max_epss": max(epss) if epss else None,
        "enrichment": enrichment,
    }


def _containment(c: Containment) -> dict[str, Any]:
    return {
        "id": c.id,
        "action": c.action.action,
        "target": c.action.target,
        "applied_at": c.applied_at.isoformat(),
        "expires_at": c.expires_at.isoformat(),
        "status": c.status,
    }


async def build_dashboard(
    *,
    alerts: AlertSource,
    vulnerabilities: VulnerabilitySource,
    enricher: Enricher,
    containments: Callable[[], list[Containment]],
    since_minutes: int,
    now: datetime,
) -> dict[str, Any]:
    errors: dict[str, str] = {}
    try:
        found = await alerts.search(since=now - timedelta(minutes=since_minutes), min_level=0, agent=None, limit=MAX_ALERTS)
    except Exception as exc:  # noqa: BLE001 - the other sections still matter
        found, errors["alerts"] = [], f"alert source failed ({type(exc).__name__})"
    try:
        vulns = await vulnerabilities.search(agent=None, min_severity=None, limit=MAX_VULNERABILITIES)
    except Exception as exc:  # noqa: BLE001
        vulns, errors["vulnerabilities"] = [], f"vulnerability source failed ({type(exc).__name__})"
    try:
        active = [_containment(c) for c in containments()]
    except Exception as exc:  # noqa: BLE001
        active, errors["containments"] = [], f"containments failed ({type(exc).__name__})"
    network = _Network(found, vulns)
    hosts, hidden = network.ranked()
    return {
        "generated_at": now.isoformat(),
        "since_minutes": since_minutes,
        "hosts": hosts,
        "hosts_hidden": hidden,
        "links": network.links(found, {h["name"] for h in hosts}),
        "alerts": _alert_section(found),
        "vulnerabilities": await _vulnerability_section(vulns, enricher),
        "containments": active,
        "errors": errors,
    }


DashboardFn = Callable[[int], Awaitable[dict[str, Any]]]


def dashboard_fn(
    alerts: AlertSource,
    vulnerabilities: VulnerabilitySource,
    enricher: Enricher,
    containments: Callable[[], list[Containment]],
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> DashboardFn:
    """The snapshot builder the service calls: sources and clock fixed, only the window varies."""

    async def build(since_minutes: int) -> dict[str, Any]:
        return await build_dashboard(
            alerts=alerts,
            vulnerabilities=vulnerabilities,
            enricher=enricher,
            containments=containments,
            since_minutes=since_minutes,
            now=clock(),
        )

    return build
