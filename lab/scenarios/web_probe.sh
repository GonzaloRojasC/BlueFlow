#!/usr/bin/env bash
# Scenario: web reconnaissance probes (path traversal and common sensitive paths).
# Expected detections: Wazuh web access-log rules on nginx and Suricata web
# attack signatures. Requests only read; the victim serves the default page.
# Run from lab/: docker compose exec attacker /scenarios/web_probe.sh
set -uo pipefail

TARGET="${1:-victim}"
PATHS=(
  "/../../etc/passwd"
  "/index.php?file=../../../../etc/passwd"
  "/.git/config"
  "/.env"
  "/wp-login.php"
  "/phpmyadmin/"
  "/cgi-bin/test.cgi"
  "/?q=<script>alert(1)</script>"
)

for path in "${PATHS[@]}"; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --path-as-is "http://$TARGET$path")
  echo "$code $path"
done
