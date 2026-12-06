"""Read-only client for the Wazuh indexer (OpenSearch)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import httpx

# Lab defaults (lab/compose.yaml): localhost-only, upstream single-node credentials.
_DEFAULT_URL = "https://127.0.0.1:9200"
_DEFAULT_USER = "admin"
_DEFAULT_PASSWORD = "SecretPassword"


@dataclass(frozen=True)
class IndexerSettings:
    url: str
    username: str
    password: str
    # The lab indexer uses a self-signed CA; set a CA bundle path to verify it.
    verify: bool | str = False

    @classmethod
    def from_env(cls) -> IndexerSettings:
        ca_bundle = os.environ.get("BLUEFLOW_INDEXER_CA")
        return cls(
            url=os.environ.get("BLUEFLOW_INDEXER_URL", _DEFAULT_URL),
            username=os.environ.get("BLUEFLOW_INDEXER_USER", _DEFAULT_USER),
            password=os.environ.get("BLUEFLOW_INDEXER_PASSWORD", _DEFAULT_PASSWORD),
            verify=ca_bundle or False,
        )


class IndexerClient:
    """Issues search requests only: BlueFlow never writes to the indexer."""

    def __init__(self, settings: IndexerSettings, transport: httpx.AsyncBaseTransport | None = None):
        self._settings = settings
        self._transport = transport

    async def search(self, index: str, body: dict[str, Any]) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(
            base_url=self._settings.url,
            auth=(self._settings.username, self._settings.password),
            verify=self._settings.verify,
            transport=self._transport,
            timeout=20.0,
        ) as client:
            response = await client.post(f"/{index}/_search", json=body)
            response.raise_for_status()
            return [hit["_source"] for hit in response.json()["hits"]["hits"]]
