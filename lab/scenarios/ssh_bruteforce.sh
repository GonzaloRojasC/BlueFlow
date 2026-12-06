#!/usr/bin/env bash
# Scenario: SSH password brute force against the lab victim.
# Expected detections: Wazuh sshd authentication-failure rules (rule group
# "authentication_failed"; repeated failures escalate to brute-force rules).
# Run from lab/: docker compose exec attacker /scenarios/ssh_bruteforce.sh
set -uo pipefail

TARGET="${1:-victim}"
ATTEMPTS="${ATTEMPTS:-12}"

for i in $(seq 1 "$ATTEMPTS"); do
  sshpass -p "wrong-password-$i" ssh \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=5 -o PreferredAuthentications=password \
    "lab@$TARGET" true 2>/dev/null
  echo "attempt $i/$ATTEMPTS sent"
done
