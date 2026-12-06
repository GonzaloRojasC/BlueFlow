"""Safety invariants of the lab Compose file (lab/compose.yaml)."""

from pathlib import Path

import pytest
import yaml

COMPOSE_FILE = Path(__file__).resolve().parents[2] / "lab" / "compose.yaml"
LAB_NETWORK = "blueflow-lab"


@pytest.fixture(scope="module")
def compose() -> dict:
    return yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def services(compose: dict) -> dict:
    return compose["services"]


def test_expected_services_exist(services: dict):
    assert {
        "wazuh.manager",
        "wazuh.indexer",
        "wazuh.dashboard",
        "victim",
        "suricata",
        "attacker",
    } <= set(services)


def test_published_ports_bind_to_loopback_only(services: dict):
    for name, service in services.items():
        for port in service.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), f"{name} publishes {port} beyond localhost"


def test_victim_and_attacker_publish_no_ports(services: dict):
    assert "ports" not in services["victim"]
    assert "ports" not in services["attacker"]


def test_images_are_pinned(services: dict):
    for name, service in services.items():
        image = service.get("image")
        if image is None:
            continue  # built locally from a Dockerfile in lab/
        tag = image.rsplit("/", 1)[-1].partition(":")[2]
        assert tag and tag != "latest", f"{name} image {image!r} is not pinned"


def test_suricata_sniffs_the_victim_network_namespace(services: dict):
    assert services["suricata"]["network_mode"] == "service:victim"


def test_suricata_home_net_is_only_the_victim(services: dict):
    victim_ip = services["victim"]["networks"]["lab"]["ipv4_address"]
    entrypoint = " ".join(services["suricata"]["entrypoint"])
    # With the default RFC 1918 HOME_NET the attacker counts as internal and
    # "$EXTERNAL_NET -> $HOME_NET" signatures (ET SCAN) never fire.
    assert f"vars.address-groups.HOME_NET=[{victim_ip}/32]" in entrypoint


def test_services_share_the_named_lab_network(compose: dict, services: dict):
    assert compose["networks"]["lab"]["name"] == LAB_NETWORK
    for name, service in services.items():
        if name == "suricata":
            continue
        assert "lab" in service.get("networks", []), f"{name} is not on the lab network"
