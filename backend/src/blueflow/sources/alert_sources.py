"""Alert sources: recorded lab fixtures and the live Wazuh indexer."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

import httpx

from blueflow.alerts import Alert
from blueflow.sources.indexer import IndexerClient, IndexerSettings

ALERTS_INDEX = "wazuh-alerts-*"


class AlertSource(Protocol):
    async def search(
        self,
        *,
        since: datetime | None = None,
        min_level: int = 0,
        agent: str | None = None,
        limit: int = 20,
    ) -> list[Alert]:
        """Alerts matching the filters, newest first."""
        ...

    async def get(self, alert_id: str) -> Alert | None: ...


class FixtureAlertSource:
    """Alerts recorded from the lab (lab/scripts/record_fixtures.py)."""

    def __init__(self, directory: Path):
        self._alerts = sorted(
            (
                Alert.from_wazuh(raw)
                for path in sorted(directory.glob("*.json"))
                for raw in json.loads(path.read_text(encoding="utf-8"))
            ),
            key=lambda alert: alert.timestamp,
            reverse=True,
        )

    async def search(
        self,
        *,
        since: datetime | None = None,
        min_level: int = 0,
        agent: str | None = None,
        limit: int = 20,
    ) -> list[Alert]:
        matches = (
            alert
            for alert in self._alerts
            if alert.level >= min_level
            and (since is None or alert.timestamp >= since)
            and (agent is None or alert.agent == agent)
        )
        return [alert for _, alert in zip(range(limit), matches)]

    async def get(self, alert_id: str) -> Alert | None:
        return next((alert for alert in self._alerts if alert.id == alert_id), None)


class IndexerAlertSource:
    """Live alerts from the Wazuh indexer, read-only."""

    def __init__(self, settings: IndexerSettings, transport: httpx.AsyncBaseTransport | None = None):
        self._client = IndexerClient(settings, transport)

    async def search(
        self,
        *,
        since: datetime | None = None,
        min_level: int = 0,
        agent: str | None = None,
        limit: int = 20,
    ) -> list[Alert]:
        filters: list[dict[str, Any]] = [{"range": {"rule.level": {"gte": min_level}}}]
        if since is not None:
            filters.append({"range": {"timestamp": {"gte": since.isoformat()}}})
        if agent is not None:
            filters.append({"term": {"agent.name": agent}})
        hits = await self._client.search(
            ALERTS_INDEX,
            {"size": limit, "sort": [{"timestamp": "desc"}], "query": {"bool": {"filter": filters}}},
        )
        return [Alert.from_wazuh(hit) for hit in hits]

    async def get(self, alert_id: str) -> Alert | None:
        hits = await self._client.search(ALERTS_INDEX, {"size": 1, "query": {"term": {"id": alert_id}}})
        return Alert.from_wazuh(hits[0]) if hits else None
