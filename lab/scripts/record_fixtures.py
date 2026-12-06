"""Run each lab scenario and record the Wazuh alerts it produced as test fixtures.

Usage (from lab/, with the lab running and VICTIM_PASSWORD set):
    python scripts/record_fixtures.py

Writes backend/tests/fixtures/wazuh/<scenario>.json. Each fixture holds only the
alerts that match the scenario's filter, raised by the victim after the scenario
started, so fixtures do not mix scenarios. Uses the lab's localhost-only indexer
and its upstream default credentials.
"""

import base64
import json
import os
import ssl
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parents[1]
FIXTURES_DIR = LAB_DIR.parent / "backend" / "tests" / "fixtures" / "wazuh"
INDEXER = "https://127.0.0.1:9200"
INDEXER_USER = os.environ.get("WAZUH_INDEXER_USER", "admin")
INDEXER_PASSWORD = os.environ.get("WAZUH_INDEXER_PASSWORD", "SecretPassword")
INGEST_WAIT_SECONDS = 25
MAX_ALERTS = 25

# Scenario -> extra filter that keeps only the alerts the scenario is meant to raise.
SCENARIO_FILTERS = {
    "ssh_bruteforce": {"term": {"location": "/var/log/auth.log"}},
    "port_scan": {"prefix": {"data.alert.signature": "ET SCAN"}},
    "web_probe": {
        "bool": {
            "should": [
                {"term": {"location": "/var/log/nginx/access.log"}},
                {"prefix": {"data.alert.signature": "ET WEB_SERVER"}},
            ],
            "minimum_should_match": 1,
        }
    },
}


def run_scenario(name: str) -> None:
    subprocess.run(
        ["docker", "compose", "exec", "-T", "attacker", f"/scenarios/{name}.sh"],
        cwd=LAB_DIR,
        check=True,
        capture_output=True,
        env={**os.environ, "MSYS_NO_PATHCONV": "1"},
    )


def search(query: dict) -> list[dict]:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # lab indexer uses a self-signed CA
    token = base64.b64encode(f"{INDEXER_USER}:{INDEXER_PASSWORD}".encode()).decode()
    request = urllib.request.Request(
        f"{INDEXER}/wazuh-alerts-*/_search",
        data=json.dumps(query).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Basic {token}"},
        method="POST",
    )
    with urllib.request.urlopen(request, context=context, timeout=30) as response:
        hits = json.load(response)["hits"]["hits"]
    return [hit["_source"] for hit in hits]


def record(name: str) -> int:
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    run_scenario(name)
    time.sleep(INGEST_WAIT_SECONDS)
    alerts = search(
        {
            "size": MAX_ALERTS,
            "sort": [{"timestamp": "asc"}],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"agent.name": "victim"}},
                        {"range": {"timestamp": {"gte": started}}},
                        SCENARIO_FILTERS[name],
                    ]
                }
            },
        }
    )
    path = FIXTURES_DIR / f"{name}.json"
    path.write_text(json.dumps(alerts, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return len(alerts)


def main() -> None:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    for name in SCENARIO_FILTERS:
        print(f"{name}: {record(name)} alerts")


if __name__ == "__main__":
    main()
