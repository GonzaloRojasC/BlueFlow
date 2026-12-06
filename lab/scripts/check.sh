#!/usr/bin/env bash
# Lab health check: Wazuh API reachable, victim agent active, indexer receiving alerts.
# Uses the upstream single-node lab defaults; everything is bound to 127.0.0.1.
set -euo pipefail

API="https://127.0.0.1:55000"
INDEXER="https://127.0.0.1:9200"
API_USER="${WAZUH_API_USER:-wazuh-wui}"
API_PASSWORD="${WAZUH_API_PASSWORD:-MyS3cr37P450r.*-}"
INDEXER_USER="${WAZUH_INDEXER_USER:-admin}"
INDEXER_PASSWORD="${WAZUH_INDEXER_PASSWORD:-SecretPassword}"

token=$(curl -sk -u "$API_USER:$API_PASSWORD" -X POST "$API/security/user/authenticate?raw=true")
if [ -z "$token" ] || [[ "$token" == *"error"* ]]; then
  echo "FAIL Wazuh API: could not authenticate"; exit 1
fi
echo "OK   Wazuh API authenticated"

agents=$(curl -sk -H "Authorization: Bearer $token" "$API/agents?status=active&select=name&pretty=false")
if echo "$agents" | grep -Eq '"name": ?"victim"'; then
  echo "OK   victim agent is active"
else
  echo "FAIL victim agent is not active: $agents"; exit 1
fi

count=$(curl -sk -u "$INDEXER_USER:$INDEXER_PASSWORD" "$INDEXER/wazuh-alerts-*/_count" \
  | sed -n 's/.*"count":\([0-9]*\).*/\1/p')
echo "OK   indexer holds ${count:-0} alerts"
