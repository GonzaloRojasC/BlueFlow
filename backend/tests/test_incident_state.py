"""Incident state and the fixed phase sequence (S2: code owns the order of phases; R6: why each move)."""

from datetime import UTC, datetime

import pytest

from blueflow.orchestrator.state import MAX_GO_BACKS, IllegalTransition, Incident, Phase
from blueflow.phases import IncidentCandidate

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)

CANDIDATE = IncidentCandidate(
    title="SSH brute force against victim",
    alert_ids=["1765000000.1"],
    src_ips=["172.30.0.2"],
    target_agent="victim",
    mitre_ids=["T1110"],
    max_level=10,
)


def incident() -> Incident:
    return Incident.open(CANDIDATE, at=NOW)


def test_new_incident_starts_in_triage_with_its_history():
    inc = incident()
    assert inc.phase is Phase.TRIAGE
    assert [(t.source, t.target) for t in inc.history] == [
        (Phase.SOURCES, Phase.DETECTION),
        (Phase.DETECTION, Phase.TRIAGE),
    ]
    assert inc.id and inc.candidate == CANDIDATE


def test_the_happy_path_follows_the_fixed_order():
    inc = incident()
    for phase in (Phase.POLICY, Phase.APPROVAL, Phase.CONTAINMENT, Phase.EVIDENCE, Phase.LESSONS, Phase.CLOSED):
        inc.advance(phase, reason=f"to {phase.value}", at=NOW)
    assert inc.phase is Phase.CLOSED
    assert inc.history[-1].reason == "to closed"


@pytest.mark.parametrize(
    ("path", "illegal"),
    [
        ((), Phase.CONTAINMENT),  # triage cannot skip policy
        ((Phase.POLICY,), Phase.LESSONS),  # policy cannot skip evidence
        ((Phase.POLICY, Phase.CONTAINMENT), Phase.POLICY),  # no going back after containment
        ((Phase.EVIDENCE, Phase.LESSONS, Phase.CLOSED), Phase.TRIAGE),  # closed is final
    ],
)
def test_illegal_transitions_are_refused_and_not_recorded(path, illegal):
    inc = incident()
    for phase in path:
        inc.advance(phase, reason="ok", at=NOW)
    before = list(inc.history)
    with pytest.raises(IllegalTransition):
        inc.advance(illegal, reason="skip", at=NOW)
    assert inc.history == before


def test_false_positive_goes_straight_to_evidence():
    inc = incident()
    inc.advance(Phase.EVIDENCE, reason="false positive", at=NOW)
    assert inc.phase is Phase.EVIDENCE


def test_go_back_to_detection_is_bounded():
    inc = incident()
    for _ in range(MAX_GO_BACKS):
        inc.advance(Phase.DETECTION, reason="need more alerts", at=NOW)
        inc.advance(Phase.TRIAGE, reason="re-detected", at=NOW)
    assert inc.go_backs == MAX_GO_BACKS
    assert not inc.can_go_back
    with pytest.raises(IllegalTransition, match="go-back"):
        inc.advance(Phase.DETECTION, reason="again", at=NOW)


def test_every_transition_needs_a_reason():
    with pytest.raises(ValueError):
        incident().advance(Phase.POLICY, reason="  ", at=NOW)


def test_history_is_a_readable_audit_trail():
    inc = incident()
    inc.advance(Phase.POLICY, reason="true positive, high", at=NOW)
    row = inc.history[-1].as_dict()
    assert row == {"from": "03_triage", "to": "04_policy", "reason": "true positive, high", "at": NOW.isoformat()}


def test_detection_cannot_close_an_incident_without_evidence():
    inc = incident()
    inc.advance(Phase.DETECTION, reason="go back", at=NOW)
    with pytest.raises(IllegalTransition):
        inc.advance(Phase.CLOSED, reason="skip evidence", at=NOW)
