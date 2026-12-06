#!/usr/bin/env bash
# One-time lab setup: fetch upstream Wazuh config, generate TLS certificates and
# download the Greenbone Community compose file into lab/.vendor (git-ignored).
set -euo pipefail

WAZUH_TAG="v4.14.11"
GREENBONE_COMPOSE_URL="https://greenbone.github.io/docs/latest/_static/compose.yaml"

LAB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VENDOR_DIR="$LAB_DIR/.vendor"
mkdir -p "$VENDOR_DIR/greenbone"

if [ ! -d "$VENDOR_DIR/wazuh-docker" ]; then
  echo "Cloning wazuh-docker $WAZUH_TAG..."
  git -c advice.detachedHead=false clone --quiet --depth 1 -b "$WAZUH_TAG" \
    https://github.com/wazuh/wazuh-docker.git "$VENDOR_DIR/wazuh-docker"
fi

CERTS_DIR="$VENDOR_DIR/wazuh-docker/single-node/config/wazuh_indexer_ssl_certs"
if [ ! -f "$CERTS_DIR/root-ca.pem" ]; then
  echo "Generating Wazuh TLS certificates..."
  docker compose -f "$VENDOR_DIR/wazuh-docker/single-node/generate-indexer-certs.yml" run --rm generator
fi

if [ ! -f "$VENDOR_DIR/greenbone/compose.yaml" ]; then
  echo "Downloading the Greenbone Community compose file..."
  curl -fsSL -o "$VENDOR_DIR/greenbone/compose.yaml" "$GREENBONE_COMPOSE_URL"
fi

if [ ! -f "$LAB_DIR/.env" ]; then
  echo "Missing lab/.env: create it with a line VICTIM_PASSWORD=<weak lab password> (see lab/README.md)."
fi

echo "Setup complete. Next: docker compose up -d --build (from lab/)."
