# BlueFlow lab

An isolated Docker lab that gives BlueFlow's agents real data to reason about and real controls to act through.

| Service | Role | Host access |
|---------|------|-------------|
| `wazuh.manager` | SIEM/XDR: rules, alerts, active response | API on `127.0.0.1:55000` |
| `wazuh.indexer` | Alert storage (OpenSearch) | `127.0.0.1:9200` |
| `wazuh.dashboard` | Wazuh web UI | `https://127.0.0.1:8443` |
| `victim` | Ubuntu target: sshd, nginx, Wazuh agent, iptables | none |
| `suricata` | IDS in the victim's network namespace; `eve.json` is shipped by the victim's agent | none |
| `attacker` | Scenario runner on the lab network | none |
| Greenbone (optional) | Vulnerability scanner, separate project | `https://127.0.0.1:443` |

Every published port is bound to `127.0.0.1`. The victim and the attacker publish nothing. `backend/tests/test_lab_compose.py` enforces both rules.

## Requirements

- Docker Desktop with about 10–14 GB of free memory (about 6 GB more with Greenbone).
- Git Bash (or any bash) to run the scripts.
- The Wazuh indexer needs `vm.max_map_count=262144` on the Docker host. On Docker Desktop for Windows, run it inside WSL 2 (`wsl -d docker-desktop sysctl -w vm.max_map_count=262144`). The setting is lost on restart.

## First run

From `lab/`:

```bash
bash scripts/setup.sh               # upstream Wazuh config, TLS certificates, Greenbone compose
echo "VICTIM_PASSWORD=<weak lab password>" > .env
docker compose up -d --build
bash scripts/check.sh               # API, victim agent, alert count
```

The lab credentials (`admin` / `SecretPassword` for the indexer and `wazuh-wui` for the API) are the upstream single-node defaults. They are acceptable only because nothing is reachable beyond localhost. Never reuse them anywhere else.

## Scenarios

```bash
docker compose exec attacker /scenarios/ssh_bruteforce.sh   # sshd authentication failures
docker compose exec attacker /scenarios/port_scan.sh        # Suricata scan signatures
docker compose exec attacker /scenarios/web_probe.sh        # web attack probes on nginx
```

All scenario traffic stays on the `blueflow-lab` network (`172.30.0.0/24`). The victim has the fixed address `172.30.0.10`, and Suricata's `HOME_NET` is only that address: with Suricata's default RFC 1918 `HOME_NET` the attacker would count as internal and inbound signatures such as `ET SCAN` would never fire.

## Recording test fixtures

`scripts/record_fixtures.py` runs each scenario and stores the alerts it raised in `backend/tests/fixtures/wazuh/<scenario>.json`, so backend tests can use real alerts without Docker:

```bash
VICTIM_PASSWORD=<lab password> python scripts/record_fixtures.py
```

## Troubleshooting

- **`Duplicate agent name: victim`**: the victim keeps its agent key in the `victim-agent-keys` volume. If that volume is deleted while the manager keeps the old agent, remove the stale agent through the Wazuh API (`DELETE /agents?agents_list=<id>&status=all&older_than=0s`) and restart the victim.
- **No variable file**: instead of `lab/.env` you can pass `VICTIM_PASSWORD=<value>` before each `docker compose` command.

## Greenbone (optional)

Start the main lab first, then:

```bash
docker compose -f .vendor/greenbone/compose.yaml -f greenbone/compose.override.yaml up -d
```

The first feed synchronisation can take a long time. Set the admin password as described in the Greenbone documentation. Greenbone's upstream images use rolling `stable` tags, so they are not pinned here.

## Teardown

```bash
docker compose down        # keep volumes
docker compose down -v     # also delete alerts, agent keys and Suricata rules
```
