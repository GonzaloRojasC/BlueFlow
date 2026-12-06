"""Phase outputs the orchestrator accepts (requirement R2: structured, validated LLM output).

Every phase agent answers with one of these objects. The SDK enforces the JSON
schema; the orchestrator validates again here, because the output decides what
happens next and can carry text that came from attacker-controlled logs.
Unknown fields are rejected, free text is length-bounded, and action targets
must be plain IPs or host names, never instructions.
"""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from typing import Annotated, Any, Literal, TypeVar

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from blueflow.alerts import plain_ip
from blueflow.enrichment import InvalidCveError, validate_cve_id

MAX_ACTIONS = 10
MAX_TTL_MINUTES = 24 * 60



def _no_controls(allowed: str):
    """Reject control and format characters (terminal escapes, NUL, bidi overrides)."""

    def check(value: str) -> str:
        bad = [c for c in value if c not in allowed and unicodedata.category(c) in ("Cc", "Cf")]
        if bad:
            raise ValueError(f"control characters are not allowed: {bad[0]!r}")
        return value

    return AfterValidator(check)


# Free text may come from attacker-controlled logs and reaches the UI, the audit log
# and later prompts: trimmed, length-bounded, and free of control characters.
ShortText = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200), _no_controls("")
]
LongText = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000), _no_controls("\n\t")
]
_HOST_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
_HOST_NAME = re.compile(_HOST_PATTERN, re.ASCII)
# The pattern also goes into the JSON schema, so the SDK makes the agent fix a bad
# value before answering (T5.5: triage wrote "victim (172.30.0.10)").
HostName = Annotated[
    str,
    Field(
        pattern=_HOST_PATTERN,
        description="The Wazuh agent name only, exactly as in the alerts (for example: victim). No IP, no notes.",
    ),
]


class PhaseOutputError(ValueError):
    """A phase agent returned output the orchestrator must not act on."""


class _Strict(BaseModel):
    # strict: no "10" -> 10 or True -> 1 coercion, matching the JSON schema the SDK enforces.
    model_config = ConfigDict(extra="forbid", strict=True)


def _check_ip(value: str) -> str:
    ip = plain_ip(value)
    if ip is None or ip != value.strip():
        raise ValueError(f"not a plain IP address: {value!r}")
    # ::ffff:a.b.c.d names an IPv4 host: keep it IPv4 so firewall rules match its traffic.
    mapped = getattr(ipaddress.ip_address(ip), "ipv4_mapped", None)
    return str(mapped) if mapped is not None else ip


def _check_host(value: str) -> str:
    if not _HOST_NAME.fullmatch(value):
        raise ValueError(f"not a plain host name: {value!r}")
    return value


# --- 02 detection --------------------------------------------------------------


class IncidentCandidate(_Strict):
    title: ShortText
    alert_ids: list[ShortText] = Field(min_length=1, max_length=50)
    src_ips: list[str] = Field(default_factory=list, max_length=20)
    target_agent: HostName
    mitre_ids: list[Annotated[str, Field(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]] = Field(
        default_factory=list, max_length=20
    )
    max_level: int = Field(ge=0, le=15)

    _ips = field_validator("src_ips")(lambda cls, v: [_check_ip(ip) for ip in v])
    _agent = field_validator("target_agent")(lambda cls, v: _check_host(v))


class DetectionReport(_Strict):
    incidents: list[IncidentCandidate] = Field(max_length=10)
    needs_more_data: bool = False
    rationale: LongText


# --- 03 triage -----------------------------------------------------------------


class Exposure(_Strict):
    kev_count: int = Field(ge=0)
    max_epss: float | None = Field(default=None, ge=0.0, le=1.0)
    top_cves: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("top_cves")
    @classmethod
    def _cves(cls, values: list[str]) -> list[str]:
        try:
            return [validate_cve_id(cve) for cve in values]
        except InvalidCveError as exc:
            raise ValueError(str(exc)) from exc


class TriageAssessment(_Strict):
    incident_title: ShortText
    verdict: Literal["true_positive", "false_positive", "benign", "needs_investigation"]
    severity: Literal["low", "medium", "high", "critical"]
    asset: HostName
    exposure: Exposure
    explanation: LongText
    confidence: float = Field(ge=0.0, le=1.0)
    # Hybrid routing: the agent may ask the orchestrator to go back to detection.
    go_back: bool = False
    go_back_reason: ShortText | None = None

    _asset = field_validator("asset")(lambda cls, v: _check_host(v))

    @model_validator(mode="after")
    def _go_back_needs_reason(self) -> TriageAssessment:
        if self.go_back and not self.go_back_reason:
            raise ValueError("go_back requires go_back_reason")
        return self


# --- 06 containment (proposal; policy and approval gates decide) -------------------


ActionKind = Literal["block_ip", "isolate_host", "disable_user", "monitor"]
_IP_ACTIONS = {"block_ip"}


class ProposedAction(_Strict):
    action: ActionKind
    target: str
    ttl_minutes: int = Field(ge=1, le=MAX_TTL_MINUTES)
    justification: ShortText
    # R5: every containment expires and can be reverted; there is no way to say otherwise.
    reversible: Literal[True] = True

    @model_validator(mode="after")
    def _typed_target(self) -> ProposedAction:
        if self.action in _IP_ACTIONS:
            self.target = _check_ip(self.target)
        else:
            _check_host(self.target)
        return self


class ResponsePlan(_Strict):
    actions: list[ProposedAction] = Field(max_length=MAX_ACTIONS)
    rationale: LongText


# --- parsing -------------------------------------------------------------------

PhaseOutput = TypeVar("PhaseOutput", bound=_Strict)


def parse_phase_output(model: type[PhaseOutput], output: Any) -> PhaseOutput:
    """Validate a phase agent's structured output (dict, or JSON text)."""
    if isinstance(output, str):
        try:
            output = json.loads(output)
        # ValueError covers JSONDecodeError and the int-size limit; deep nesting recurses.
        except (ValueError, RecursionError) as exc:
            raise PhaseOutputError(f"{model.__name__}: output is not JSON: {exc}") from exc
    if not isinstance(output, dict):
        raise PhaseOutputError(f"{model.__name__}: output must be a JSON object")
    try:
        return model.model_validate(output)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()
        )
        raise PhaseOutputError(f"{model.__name__}: {details}") from exc


def json_schema(model: type[BaseModel]) -> dict[str, Any]:
    """JSON schema for the SDK's ``output_format`` (unknown fields forbidden)."""
    return model.model_json_schema()
