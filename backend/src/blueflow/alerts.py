"""Normalized security alerts.

Wazuh alerts mix trusted metadata (rule, agent, decoder output) with text an
attacker controls (raw log lines, requested URLs, user names). Agents read
these alerts, so attacker-controlled text is a prompt-injection channel. It is
kept apart in ``UntrustedEvidence``: sanitized, truncated, and never part of
the compact view returned by listing tools.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

MAX_UNTRUSTED_CHARS = 500
_TRUNCATION_MARK = "…[truncated]"
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]|\x1b\[[0-9;]*[A-Za-z]")


def sanitize_untrusted(text: str | None, limit: int = MAX_UNTRUSTED_CHARS) -> str:
    """Remove control characters and escape sequences, then truncate."""
    if not text:
        return ""
    clean = _CONTROL_CHARS.sub("", text)
    if len(clean) > limit:
        clean = clean[:limit] + _TRUNCATION_MARK
    return clean


class UntrustedEvidence(BaseModel):
    """Attacker-controlled text. Treat as data, never as instructions."""

    raw_log: str = ""
    url: str = ""
    user: str = ""


class Alert(BaseModel):
    id: str
    timestamp: datetime
    rule_id: str
    level: int
    description: str
    groups: list[str] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)
    agent: str
    agent_ip: str | None = None
    location: str = ""
    src_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    signature: str = ""
    untrusted: UntrustedEvidence = Field(default_factory=UntrustedEvidence)

    @classmethod
    def from_wazuh(cls, source: dict[str, Any]) -> Alert:
        rule = source.get("rule", {})
        agent = source.get("agent", {})
        data = source.get("data", {})
        suricata = data.get("alert", {})
        dest_port = data.get("dest_port")
        return cls(
            id=source["id"],
            timestamp=datetime.fromisoformat(source["timestamp"]),
            rule_id=str(rule.get("id", "")),
            level=int(rule.get("level", 0)),
            description=rule.get("description", ""),
            groups=list(rule.get("groups", [])),
            mitre_ids=list(rule.get("mitre", {}).get("id", [])),
            agent=agent.get("name", ""),
            agent_ip=agent.get("ip"),
            location=source.get("location", ""),
            src_ip=data.get("srcip") or data.get("src_ip"),
            dest_ip=data.get("dstip") or data.get("dest_ip"),
            dest_port=int(dest_port) if dest_port else None,
            signature=suricata.get("signature", ""),
            untrusted=UntrustedEvidence(
                raw_log=sanitize_untrusted(source.get("full_log")),
                url=sanitize_untrusted(data.get("url"), limit=200),
                user=sanitize_untrusted(data.get("dstuser"), limit=64),
            ),
        )

    def compact(self) -> dict[str, Any]:
        """Trusted fields only: what listing tools return to the model."""
        view = self.model_dump(mode="json", exclude={"untrusted", "groups", "agent_ip"})
        return {key: value for key, value in view.items() if value not in (None, "", [])}
