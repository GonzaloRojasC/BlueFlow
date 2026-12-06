"""Recorded Wazuh alerts from the lab scenarios (lab/scripts/record_fixtures.py)."""

import ipaddress
import json
import re
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures" / "wazuh"
SCENARIOS = ("ssh_bruteforce", "port_scan", "web_probe")


def load(scenario: str) -> list[dict]:
    return json.loads((FIXTURES / f"{scenario}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_fixture_holds_real_victim_alerts(scenario: str):
    alerts = load(scenario)
    assert alerts, f"{scenario} fixture is empty"
    for alert in alerts:
        assert alert["agent"]["name"] == "victim"
        assert alert["rule"]["id"]
        assert isinstance(alert["rule"]["level"], int)
        assert alert["timestamp"]


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_fixture_only_contains_lab_addresses(scenario: str):
    text = (FIXTURES / f"{scenario}.json").read_text(encoding="utf-8")
    addresses = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text))
    lab = ipaddress.ip_network("172.30.0.0/24")
    outside = {a for a in addresses if ipaddress.ip_address(a) not in lab}
    assert not outside, f"{scenario} fixture leaks non-lab addresses: {outside}"


def test_ssh_fixture_reaches_brute_force_rule():
    rule_ids = {alert["rule"]["id"] for alert in load("ssh_bruteforce")}
    assert "5760" in rule_ids  # sshd: authentication failed
    assert "5763" in rule_ids  # sshd: brute force


def test_port_scan_fixture_has_suricata_scan_signatures():
    signatures = [alert["data"]["alert"]["signature"] for alert in load("port_scan")]
    assert signatures
    assert all(signature.startswith("ET SCAN") for signature in signatures)


def test_web_probe_fixture_has_web_attack_rule():
    rule_ids = {alert["rule"]["id"] for alert in load("web_probe")}
    assert "31104" in rule_ids  # Common web attack
