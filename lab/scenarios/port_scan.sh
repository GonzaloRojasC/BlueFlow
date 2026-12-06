#!/usr/bin/env bash
# Scenario: TCP SYN port scan of the lab victim.
# Expected detections: Suricata "ET SCAN Suspicious inbound to ..." signatures in
# eve.json (they watch database and VNC ports), forwarded to Wazuh by the agent.
# Run from lab/: docker compose exec attacker /scenarios/port_scan.sh
set -euo pipefail

TARGET="${1:-victim}"
nmap -sS -T4 -p 1-1024,1433,1521,3306,5432,5900 "$TARGET"
