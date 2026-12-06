"""Dashboard snapshot (UI v2 T5.1, S13): read-only aggregates over alerts, vulnerabilities and containments.

Sources and the enricher are fakes: no network, no LLM.
"""

import ast
import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import blueflow.dashboard as dashboard_module
from blueflow.alerts import Alert
from blueflow.dashboard import MAX_HOSTS, build_dashboard
from blueflow.enrichment import CveEnrichment, EnrichmentUnavailableError, KevEntry
from blueflow.events import EventBus
from blueflow.phases import ProposedAction
from blueflow.response.containment import Containment
from blueflow.service import BlueFlowService, UiApprovals
from blueflow.sources.vulnerabilities import Vulnerability

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def alert(n: int, **kw) -> Alert:
    base = dict(
        id=f"a{n}",
        timestamp=NOW - timedelta(minutes=n),
        rule_id="5710",
        level=5,
        description="sshd: attempt to login using a non-existent user",
        agent="victim",
        agent_ip="172.30.0.10",
        src_ip="172.30.0.2",
        dest_ip="172.30.0.10",
        dest_port=22,
    )
    base.update(kw)
    return Alert(**base)


def vuln(cve: str, severity: str = "High", cvss: float | None = 7.5, agent: str = "victim", package: str = "openssl") -> Vulnerability:
    return Vulnerability(cve=cve, severity=severity, cvss=cvss, package=package, agent=agent)


class FakeAlerts:
    def __init__(self, alerts: list[Alert] | Exception):
        self.alerts = alerts
        self.calls: list[dict] = []

    async def search(self, *, since=None, min_level=0, agent=None, limit=20):
        self.calls.append({"since": since, "min_level": min_level, "agent": agent, "limit": limit})
        if isinstance(self.alerts, Exception):
            raise self.alerts
        return [a for a in self.alerts if since is None or a.timestamp >= since][:limit]

    async def get(self, alert_id):  # pragma: no cover - not used
        return None


class FakeVulns:
    def __init__(self, vulns: list[Vulnerability] | Exception):
        self.vulns = vulns
        self.calls: list[dict] = []

    async def search(self, *, agent=None, min_severity=None, limit=20):
        self.calls.append({"agent": agent, "min_severity": min_severity, "limit": limit})
        if isinstance(self.vulns, Exception):
            raise self.vulns
        return sorted(self.vulns, key=lambda v: v.cvss or -1, reverse=True)[:limit]


class FakeEnricher:
    def __init__(self, rows: dict[str, CveEnrichment] | Exception | None = None):
        self.rows = rows or {}
        self.asked: list[list[str]] = []

    async def enrich(self, cve_ids):
        self.asked.append(list(cve_ids))
        if isinstance(self.rows, Exception):
            raise self.rows
        return [self.rows[c] for c in cve_ids if c in self.rows]


def containment(n: int, target: str = "172.30.0.2", minutes: int = 30, action: str = "block_ip") -> Containment:
    return Containment(
        id=f"c{n}",
        action=ProposedAction(action=action, target=target, ttl_minutes=minutes, justification="stop the attack"),
        applied_at=NOW,
        expires_at=NOW + timedelta(minutes=minutes),
    )


def snapshot(alerts=None, vulns=None, enricher=None, containments=(), minutes=60):
    return asyncio.run(
        build_dashboard(
            alerts=FakeAlerts(alerts if alerts is not None else []),
            vulnerabilities=FakeVulns(vulns if vulns is not None else []),
            enricher=enricher or FakeEnricher(),
            containments=lambda: list(containments),
            since_minutes=minutes,
            now=NOW,
        )
    )


def test_counts_alerts_by_level_rule_source_and_port() -> None:
    alerts = [
        alert(1),
        alert(2),
        alert(3, rule_id="31151", level=10, description="web scan", dest_port=80, src_ip="172.30.0.2"),
        alert(4, rule_id="87000", level=13, description="suricata: exploit", dest_port=443, src_ip="10.0.0.9"),
    ]
    data = snapshot(alerts)["alerts"]
    assert data["total"] == 4
    assert data["by_level"] == {"low": 2, "medium": 1, "high": 1}
    assert data["by_rule"][0] == {"rule_id": "5710", "description": alert(1).description, "level": 5, "count": 2}
    assert {r["rule_id"] for r in data["by_rule"]} == {"5710", "31151", "87000"}
    assert data["by_source"][0] == {"src_ip": "172.30.0.2", "count": 3}
    assert {(p["port"], p["service"]) for p in data["ports"]} == {(22, "ssh"), (80, "http"), (443, "https")}
    assert data["by_agent"] == [{"agent": "victim", "count": 4}]


def test_level_buckets_follow_wazuh_ranges() -> None:
    levels = [0, 6, 7, 11, 12, 15]
    data = snapshot([alert(i + 1, level=lv) for i, lv in enumerate(levels)])["alerts"]
    assert data["by_level"] == {"low": 2, "medium": 2, "high": 2}


def test_unknown_ports_have_no_service_and_missing_ports_are_skipped() -> None:
    data = snapshot([alert(1, dest_port=31337), alert(2, dest_port=None)])["alerts"]
    assert data["ports"] == [{"port": 31337, "service": None, "count": 1}]


def test_hosts_come_from_the_data_not_from_a_fixed_list() -> None:
    assert snapshot()["hosts"] == []
    data = snapshot(
        [
            alert(1),
            alert(2, agent="attacker", agent_ip="172.30.0.2", src_ip=None, dest_ip=None, dest_port=None),
            alert(3, src_ip="8.8.8.8"),
        ],
        vulns=[vuln("CVE-2024-0001"), vuln("CVE-2024-0002", agent="victim"), vuln("CVE-2024-0003", agent="db01")],
    )
    hosts = {h["name"]: h for h in data["hosts"]}
    assert set(hosts) == {"victim", "attacker", "8.8.8.8", "db01"}
    assert hosts["victim"] == {
        "name": "victim",
        "ip": "172.30.0.10",
        "role": "monitored",
        "alerts": 2,
        "as_source": 0,
        "vulnerabilities": 2,
    }
    assert hosts["attacker"]["role"] == "monitored" and hosts["attacker"]["as_source"] == 1  # alert 1 came from its IP
    assert hosts["db01"]["ip"] is None and hosts["db01"]["vulnerabilities"] == 1  # known only from vulnerabilities
    assert hosts["8.8.8.8"] == {"name": "8.8.8.8", "ip": "8.8.8.8", "role": "external", "alerts": 0, "as_source": 1, "vulnerabilities": 0}


def test_an_address_that_is_not_an_agent_is_internal_or_external_by_its_range() -> None:
    hosts = {h["name"]: h["role"] for h in snapshot([alert(1, src_ip="192.168.5.9"), alert(2, src_ip="203.0.114.7"), alert(3, src_ip="8.8.4.4")])["hosts"]}
    assert hosts["192.168.5.9"] == "internal"
    assert hosts["8.8.4.4"] == "external"


def test_a_source_ip_that_belongs_to_an_agent_is_that_agent() -> None:
    data = snapshot([alert(1), alert(2, agent="attacker", agent_ip="172.30.0.2", src_ip=None, dest_ip=None, dest_port=None)])
    assert "172.30.0.2" not in {h["name"] for h in data["hosts"]}
    assert {"source": "attacker", "target": "victim", "port": 22, "service": "ssh", "count": 1} in data["links"]


def test_links_group_traffic_between_hosts() -> None:
    data = snapshot([alert(1), alert(2), alert(3, dest_port=80)])
    links = data["links"]
    assert {"source": "172.30.0.2", "target": "victim", "port": 22, "service": "ssh", "count": 2} in links
    assert {"source": "172.30.0.2", "target": "victim", "port": 80, "service": "http", "count": 1} in links


def test_hosts_are_bounded_and_the_busiest_win() -> None:
    alerts = [alert(i + 1, src_ip=f"10.1.{i // 250}.{i % 250 + 1}", dest_ip="10.9.9.9", agent_ip=None, agent="victim") for i in range(40)]
    alerts += [alert(100 + i, src_ip="10.7.7.7", agent_ip=None, agent="victim") for i in range(5)]
    data = snapshot(alerts, minutes=1440)
    names = [h["name"] for h in data["hosts"]]
    assert len(names) == MAX_HOSTS and data["hosts_hidden"] > 0
    assert "10.7.7.7" in names and "victim" in names
    kept = set(names)
    assert all(link["source"] in kept and link["target"] in kept for link in data["links"])


def test_alerts_without_a_source_ip_make_no_link() -> None:
    assert snapshot([alert(1, src_ip=None)])["links"] == []
    assert snapshot()["hosts_hidden"] == 0


def test_lists_are_bounded() -> None:
    alerts = [alert(i + 1, rule_id=str(1000 + i), src_ip=f"10.0.{i // 250}.{i % 250 + 1}", dest_port=1000 + i) for i in range(100)]
    data = snapshot(alerts)
    assert len(data["alerts"]["by_rule"]) <= 8
    assert len(data["alerts"]["by_source"]) <= 8
    assert len(data["alerts"]["ports"]) <= 8
    assert len(data["links"]) <= 12


def test_asks_the_sources_for_the_window_and_caps_what_it_reads() -> None:
    alerts, vulns = FakeAlerts([alert(1)]), FakeVulns([])
    asyncio.run(
        build_dashboard(
            alerts=alerts,
            vulnerabilities=vulns,
            enricher=FakeEnricher(),
            containments=lambda: [],
            since_minutes=45,
            now=NOW,
        )
    )
    assert alerts.calls == [{"since": NOW - timedelta(minutes=45), "min_level": 0, "agent": None, "limit": 500}]
    assert vulns.calls[0]["limit"] <= 200


def test_marks_a_truncated_read() -> None:
    data = snapshot([alert(i + 1) for i in range(500)], minutes=1440)["alerts"]
    assert data["truncated"] is True
    assert snapshot([alert(1)])["alerts"]["truncated"] is False


def test_vulnerabilities_with_epss_and_kev() -> None:
    kev = KevEntry(vendor="v", product="p", name="n", date_added="2024-01-01")
    enricher = FakeEnricher(
        {
            "CVE-2024-0001": CveEnrichment(cve="CVE-2024-0001", epss=0.91, epss_percentile=0.99, in_kev=True, kev=kev),
            "CVE-2024-0002": CveEnrichment(cve="CVE-2024-0002", epss=0.02, epss_percentile=0.3),
        }
    )
    data = snapshot(
        vulns=[vuln("CVE-2024-0002", "Medium", 5.0), vuln("CVE-2024-0001", "Critical", 9.8), vuln("CVE-2024-0003", "Low", 2.0)],
        enricher=enricher,
    )["vulnerabilities"]
    assert data["total"] == 3
    assert data["by_severity"] == {"critical": 1, "high": 0, "medium": 1, "low": 1}
    assert [v["cve"] for v in data["top"]] == ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
    top = data["top"][0]
    assert (top["epss"], top["in_kev"], top["agent"], top["package"], top["cvss"]) == (0.91, True, "victim", "openssl", 9.8)
    assert data["top"][2]["epss"] is None and data["top"][2]["in_kev"] is False
    assert data["kev_count"] == 1
    assert data["max_epss"] == 0.91
    assert data["enrichment"] == "ok"


def test_an_unreachable_enricher_leaves_the_rest_in_place() -> None:
    data = snapshot(vulns=[vuln("CVE-2024-0001")], enricher=FakeEnricher(EnrichmentUnavailableError("kev down")))["vulnerabilities"]
    assert data["enrichment"] == "unavailable"
    assert data["top"][0]["cve"] == "CVE-2024-0001" and data["top"][0]["epss"] is None
    assert data["kev_count"] == 0 and data["max_epss"] is None


def test_only_valid_cve_ids_go_to_the_enricher() -> None:
    enricher = FakeEnricher()
    snapshot(vulns=[vuln("CVE-2024-0001"), vuln("not a cve; rm -rf /"), vuln("")], enricher=enricher)
    assert enricher.asked == [["CVE-2024-0001"]]


def test_a_failing_alert_source_does_not_hide_the_other_sections() -> None:
    data = snapshot(alerts=None, vulns=[vuln("CVE-2024-0001")], containments=[containment(1)])
    failing = asyncio.run(
        build_dashboard(
            alerts=FakeAlerts(RuntimeError("indexer down")),
            vulnerabilities=FakeVulns([vuln("CVE-2024-0001")]),
            enricher=FakeEnricher(),
            containments=lambda: [containment(1)],
            since_minutes=60,
            now=NOW,
        )
    )
    assert failing["alerts"]["total"] == 0
    assert "alerts" in failing["errors"] and "indexer down" not in json.dumps(failing["errors"])
    assert failing["vulnerabilities"]["total"] == 1 and len(failing["containments"]) == 1
    assert data["errors"] == {}


def test_a_failing_vulnerability_source_is_reported_too() -> None:
    data = asyncio.run(
        build_dashboard(
            alerts=FakeAlerts([alert(1)]),
            vulnerabilities=FakeVulns(RuntimeError("boom")),
            enricher=FakeEnricher(),
            containments=lambda: [],
            since_minutes=60,
            now=NOW,
        )
    )
    assert "vulnerabilities" in data["errors"] and data["alerts"]["total"] == 1


def test_active_containments_come_with_their_expiry() -> None:
    items = snapshot(containments=[containment(1, minutes=30), containment(2, "victim", 60, "isolate_host")])["containments"]
    assert items[0] == {
        "id": "c1",
        "action": "block_ip",
        "target": "172.30.0.2",
        "applied_at": NOW.isoformat(),
        "expires_at": (NOW + timedelta(minutes=30)).isoformat(),
        "status": "active",
    }
    assert [c["id"] for c in items] == ["c1", "c2"]


def test_the_snapshot_is_plain_json() -> None:
    data = snapshot([alert(1)], [vuln("CVE-2024-0001")], containments=[containment(1)])
    assert json.loads(json.dumps(data)) == data
    assert data["generated_at"] == NOW.isoformat() and data["since_minutes"] == 60


def test_it_cannot_reach_what_acts() -> None:
    tree = ast.parse(Path(dashboard_module.__file__).read_text(encoding="utf-8"))
    imported = {
        node.module or ""
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
    } | {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    for forbidden in ("blueflow.orchestrator", "blueflow.tools", "blueflow.chat", "blueflow.service", "blueflow.closure", "blueflow.response.gate"):
        assert not any(name == forbidden or name.startswith(forbidden + ".") for name in imported), forbidden


# --- the WebSocket message ---------------------------------------------------------------


async def _noop_run(since_minutes: int, model: str | None = None) -> None:  # pragma: no cover
    return None


def service_with(dashboard) -> BlueFlowService:
    bus = EventBus()
    return BlueFlowService(bus, _noop_run, UiApprovals(bus), dashboard=dashboard)


def ask(service: BlueFlowService, message: object) -> dict:
    return asyncio.run(service.handle(json.dumps(message)))


def test_the_dashboard_message_returns_the_snapshot_for_the_window() -> None:
    seen: list[int] = []

    async def build(since_minutes: int) -> dict:
        seen.append(since_minutes)
        return {"alerts": {"total": 1}}

    reply = ask(service_with(build), {"type": "dashboard", "since_minutes": 15})
    assert reply == {"type": "dashboard", "data": {"alerts": {"total": 1}}}
    assert seen == [15]


def test_the_dashboard_window_defaults_to_an_hour() -> None:
    seen: list[int] = []

    async def build(since_minutes: int) -> dict:
        seen.append(since_minutes)
        return {}

    ask(service_with(build), {"type": "dashboard"})
    assert seen == [60]


@pytest.mark.parametrize(
    "message",
    [
        {"type": "dashboard", "since_minutes": 0},
        {"type": "dashboard", "since_minutes": 1441},
        {"type": "dashboard", "since_minutes": "30"},
        {"type": "dashboard", "since_minutes": True},
        {"type": "dashboard", "extra": 1},
        {"type": "dashboard", "since_minutes": None},
    ],
)
def test_the_dashboard_message_is_strict(message: dict) -> None:
    async def build(since_minutes: int) -> dict:  # pragma: no cover - must not be reached
        raise AssertionError("not reachable")

    assert ask(service_with(build), message)["type"] == "error"


def test_without_a_dashboard_the_message_is_refused() -> None:
    assert ask(service_with(None), {"type": "dashboard"}) == {"type": "error", "error": "dashboard is not available"}


def test_a_failing_build_is_an_error_message_without_details() -> None:
    async def build(since_minutes: int) -> dict:
        raise RuntimeError("secret token abc123")

    reply = ask(service_with(build), {"type": "dashboard"})
    assert reply["type"] == "dashboard_error"
    assert "abc123" not in json.dumps(reply)


def test_a_slow_build_times_out_instead_of_holding_the_socket() -> None:
    async def build(since_minutes: int) -> dict:
        await asyncio.sleep(5)
        return {}

    bus = EventBus()
    service = BlueFlowService(bus, _noop_run, UiApprovals(bus), dashboard=build, dashboard_timeout=0.05)
    reply = asyncio.run(service.handle(json.dumps({"type": "dashboard"})))
    assert reply == {"type": "dashboard_error", "error": "the dashboard took too long"}


def test_dashboard_fn_builds_the_snapshot_for_the_window_with_the_clock() -> None:
    from blueflow.dashboard import dashboard_fn

    alerts = FakeAlerts([alert(1)])
    build = dashboard_fn(alerts, FakeVulns([]), FakeEnricher(), lambda: [containment(1)], clock=lambda: NOW)
    data = asyncio.run(build(30))
    assert data["since_minutes"] == 30 and data["generated_at"] == NOW.isoformat()
    assert alerts.calls[0]["since"] == NOW - timedelta(minutes=30)
    assert [c["id"] for c in data["containments"]] == ["c1"]
