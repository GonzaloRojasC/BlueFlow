"""Normalized security alerts.

Wazuh alerts mix trusted metadata (rule, agent, decoder output) with text an
attacker controls (raw log lines, requested URLs, user names). Agents read
these alerts, so attacker-controlled text is a prompt-injection channel. It is
kept apart in ``UntrustedEvidence``: sanitized, truncated, and never part of
the compact view returned by listing tools.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

MAX_UNTRUSTED_CHARS = 500
_TRUNCATION_MARK = "…[truncated]"
# Whole ANSI/VT escape sequences first, so no "[31m" or "0;title" residue is left.
# Control strings (OSC, DCS, SOS, PM, APC) run to BEL or ST, or to the end if unterminated.
_ESCAPE_SEQUENCES = re.compile(
    r"(?:\x1b[]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x9c\x1b]*(?:\x07|\x9c|\x1b\\|$)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]|\x9b[0-?]*[ -/]*[@-~]|\x1b[@-_]"
)
# Line breaks and tabs would let text fake structure: flatten them to a space.
_LINE_BREAKS = re.compile(r"[\t\n\r\v\f\x85  ]+")
# Remaining C0/C1 controls, bidi overrides/isolates, zero-width and direction marks.
_INVISIBLE = re.compile(r"[\x00-\x1f\x7f-\x9f​-‏‪-‮⁠-⁤⁦-⁩﻿]")


def sanitize_untrusted(text: str | None, limit: int = MAX_UNTRUSTED_CHARS) -> str:
    """Strip escape sequences and invisible characters, flatten line breaks, truncate."""
    if not text:
        return ""
    clean = _ESCAPE_SEQUENCES.sub("", str(text))
    clean = _LINE_BREAKS.sub(" ", clean)
    clean = _INVISIBLE.sub("", clean)
    if len(clean) > limit:
        clean = clean[:limit] + _TRUNCATION_MARK
    return clean


def _ip_or_none(value: Any) -> str | None:
    """Keep only syntactically valid IP addresses; log-derived junk is dropped.

    IPv6 zone ids ("fe80::1%<anything>") are free text, so they are rejected too.
    """
    if not value:
        return None
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if getattr(address, "scope_id", None) is not None:
        return None
    return str(address)


plain_ip = _ip_or_none  # public name, reused to validate action targets


def _port_or_none(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def _utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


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
        # Trusted fields are still sanitized: some (agent name, location, rule
        # descriptions that interpolate log values) can carry crafted text.
        return cls(
            id=source["id"],
            timestamp=_utc(source["timestamp"]),
            rule_id=str(rule.get("id", "")),
            level=int(rule.get("level", 0)),
            description=sanitize_untrusted(rule.get("description"), limit=200),
            groups=list(rule.get("groups", [])),
            mitre_ids=list(rule.get("mitre", {}).get("id", [])),
            agent=sanitize_untrusted(agent.get("name"), limit=64),
            agent_ip=_ip_or_none(agent.get("ip")),
            location=sanitize_untrusted(source.get("location"), limit=200),
            src_ip=_ip_or_none(data.get("srcip") or data.get("src_ip")),
            dest_ip=_ip_or_none(data.get("dstip") or data.get("dest_ip")),
            dest_port=_port_or_none(data.get("dest_port")),
            signature=sanitize_untrusted(suricata.get("signature"), limit=200),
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
