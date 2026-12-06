"""Incident state and the fixed phase sequence (S2 hybrid orchestration, R6 audit).

Code owns the order of phases (Fig. 2 of the monograph):

    01 sources -> 02 detection -> 03 triage -> 04 policy -> 05 approval
    -> 06 containment -> 07 evidence -> 08 lessons -> closed

Agents work inside a phase; they cannot choose the next one. The only
agent-driven move is triage asking to go back to detection, and it is bounded
per incident. Response planning happens on entry to 04 policy: the response
agent proposes, the deterministic policy decides. Every transition is recorded
with its reason and time.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from blueflow.phases import IncidentCandidate, ResponsePlan, TriageAssessment

MAX_GO_BACKS = 2


class Phase(StrEnum):
    SOURCES = "01_sources"
    DETECTION = "02_detection"
    TRIAGE = "03_triage"
    POLICY = "04_policy"
    APPROVAL = "05_approval"
    CONTAINMENT = "06_containment"
    EVIDENCE = "07_evidence"
    LESSONS = "08_lessons"
    CLOSED = "closed"


TRANSITIONS: dict[Phase, frozenset[Phase]] = {
    Phase.SOURCES: frozenset({Phase.DETECTION}),
    # Detection again only through a triage go-back (re-detection of this incident).
    Phase.DETECTION: frozenset({Phase.TRIAGE}),
    # Evidence directly when the incident is not a true positive.
    Phase.TRIAGE: frozenset({Phase.DETECTION, Phase.POLICY, Phase.EVIDENCE}),
    # Approval only for actions that need it; evidence when everything was denied.
    Phase.POLICY: frozenset({Phase.APPROVAL, Phase.CONTAINMENT, Phase.EVIDENCE}),
    Phase.APPROVAL: frozenset({Phase.CONTAINMENT, Phase.EVIDENCE}),
    Phase.CONTAINMENT: frozenset({Phase.EVIDENCE}),
    Phase.EVIDENCE: frozenset({Phase.LESSONS}),
    Phase.LESSONS: frozenset({Phase.CLOSED}),
    Phase.CLOSED: frozenset(),
}


class IllegalTransition(RuntimeError):
    """A move the fixed phase sequence does not allow."""


@dataclass(frozen=True)
class Transition:
    source: Phase
    target: Phase
    reason: str
    at: datetime

    def as_dict(self) -> dict[str, str]:
        return {"from": self.source.value, "to": self.target.value, "reason": self.reason, "at": self.at.isoformat()}


@dataclass
class Incident:
    id: str
    candidate: IncidentCandidate
    phase: Phase = Phase.SOURCES
    history: list[Transition] = field(default_factory=list)
    go_backs: int = 0
    triage: TriageAssessment | None = None
    plan: ResponsePlan | None = None
    # Gate outcomes (blueflow.response.ActionOutcome), kept generic to avoid an import cycle.
    outcomes: list[Any] = field(default_factory=list)
    # Set on closure (T7): SHA-256 of evidence.json when a store wrote it, and the lessons.
    evidence_sha256: str | None = None
    lessons: Any = None

    @classmethod
    def open(cls, candidate: IncidentCandidate, at: datetime) -> Incident:
        incident = cls(id=uuid.uuid4().hex[:12], candidate=candidate)
        incident.advance(Phase.DETECTION, reason="alerts read from the sources", at=at)
        incident.advance(Phase.TRIAGE, reason=f"detected: {candidate.title}", at=at)
        return incident

    @property
    def can_go_back(self) -> bool:
        return self.phase is Phase.TRIAGE and self.go_backs < MAX_GO_BACKS

    def advance(self, target: Phase, reason: str, at: datetime) -> None:
        if not reason.strip():
            raise ValueError("every transition needs a reason")
        if target not in TRANSITIONS[self.phase]:
            raise IllegalTransition(f"{self.phase.value} -> {target.value} is not allowed")
        go_back = self.phase is Phase.TRIAGE and target is Phase.DETECTION
        if go_back and not self.can_go_back:
            raise IllegalTransition(f"go-back limit of {MAX_GO_BACKS} reached for incident {self.id}")
        self.history.append(Transition(self.phase, target, reason.strip(), at))
        self.phase = target
        if go_back:
            self.go_backs += 1
