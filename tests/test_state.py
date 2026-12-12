"""Finding status transitions (orchestrator/state.py)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.orchestrator.state import ALLOWED_TRANSITIONS, IllegalTransition, transition


def _finding(status: FindingStatus = FindingStatus.CANDIDATE) -> Finding:
    fp, fp_loc = compute_fingerprints(
        category="sqli", cwe="CWE-89", path="a.php", symbol=None, snippet="foo()", start_line=1
    )
    return Finding(
        id="1",
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.AI_SAST,
        rule_id="r1",
        category="sqli",
        title="t",
        description="d",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path="a.php", start_line=1),
        snippet="foo()",
        status=status,
        run_id="run1",
        created_at=datetime.now(UTC),
    )


def test_candidate_to_validated() -> None:
    f = _finding(FindingStatus.CANDIDATE)
    out = transition(f, FindingStatus.VALIDATED, "matched")
    assert out.status == FindingStatus.VALIDATED
    assert out.validation_note == "matched"
    assert f.status == FindingStatus.CANDIDATE  # original untouched


def test_candidate_to_unverified_and_dropped_allowed() -> None:
    assert transition(_finding(), FindingStatus.UNVERIFIED).status == FindingStatus.UNVERIFIED
    assert transition(_finding(), FindingStatus.DROPPED).status == FindingStatus.DROPPED


def test_candidate_cannot_go_to_approved_directly() -> None:
    with pytest.raises(IllegalTransition):
        transition(_finding(), FindingStatus.APPROVED)


def test_validated_transitions() -> None:
    f = _finding(FindingStatus.VALIDATED)
    assert transition(f, FindingStatus.APPROVED).status == FindingStatus.APPROVED
    assert transition(f, FindingStatus.REJECTED).status == FindingStatus.REJECTED
    assert transition(f, FindingStatus.CONFIRMED_DYNAMIC).status == FindingStatus.CONFIRMED_DYNAMIC
    assert transition(f, FindingStatus.FALSE_POSITIVE_DYNAMIC).status == FindingStatus.FALSE_POSITIVE_DYNAMIC


def test_unverified_transitions() -> None:
    f = _finding(FindingStatus.UNVERIFIED)
    assert transition(f, FindingStatus.VALIDATED).status == FindingStatus.VALIDATED
    assert transition(f, FindingStatus.DROPPED).status == FindingStatus.DROPPED
    assert transition(f, FindingStatus.REJECTED).status == FindingStatus.REJECTED
    with pytest.raises(IllegalTransition):
        transition(f, FindingStatus.APPROVED)


def test_approved_transitions() -> None:
    f = _finding(FindingStatus.APPROVED)
    assert transition(f, FindingStatus.CONFIRMED_DYNAMIC).status == FindingStatus.CONFIRMED_DYNAMIC
    assert transition(f, FindingStatus.FALSE_POSITIVE_DYNAMIC).status == FindingStatus.FALSE_POSITIVE_DYNAMIC
    assert transition(f, FindingStatus.REJECTED).status == FindingStatus.REJECTED
    with pytest.raises(IllegalTransition):
        transition(f, FindingStatus.VALIDATED)


@pytest.mark.parametrize(
    "terminal",
    [FindingStatus.DROPPED, FindingStatus.REJECTED, FindingStatus.CONFIRMED_DYNAMIC, FindingStatus.FALSE_POSITIVE_DYNAMIC],
)
def test_terminal_statuses_have_no_outgoing_transitions(terminal: FindingStatus) -> None:
    assert ALLOWED_TRANSITIONS[terminal] == set()
    with pytest.raises(IllegalTransition):
        transition(_finding(terminal), FindingStatus.VALIDATED)


def test_illegal_transition_exposes_from_and_to() -> None:
    try:
        transition(_finding(FindingStatus.CANDIDATE), FindingStatus.APPROVED)
    except IllegalTransition as exc:
        assert exc.from_status == FindingStatus.CANDIDATE
        assert exc.to_status == FindingStatus.APPROVED
    else:
        pytest.fail("expected IllegalTransition")
