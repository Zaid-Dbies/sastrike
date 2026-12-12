"""Finding status transitions. The Finding schema (contracts/finding.py) only documents the lifecycle;
this module is the single place that enforces it."""

from __future__ import annotations

from sastrike.contracts.finding import Finding, FindingStatus


class IllegalTransition(Exception):
    """Raised when a status transition is not in ALLOWED_TRANSITIONS."""

    def __init__(self, from_status: FindingStatus, to_status: FindingStatus) -> None:
        self.from_status = from_status
        self.to_status = to_status
        super().__init__(f"illegal finding transition: {from_status} -> {to_status}")


ALLOWED_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.CANDIDATE: {
        FindingStatus.VALIDATED,
        FindingStatus.UNVERIFIED,
        FindingStatus.DROPPED,
    },
    FindingStatus.VALIDATED: {
        FindingStatus.APPROVED,
        FindingStatus.REJECTED,
        FindingStatus.CONFIRMED_DYNAMIC,
        FindingStatus.FALSE_POSITIVE_DYNAMIC,
        # Auditor: a VALIDATED finding whose verdict is needs_manual/needs_dynamic is flagged
        # back to UNVERIFIED rather than silently kept VALIDATED (which would make it look confirmed).
        FindingStatus.UNVERIFIED,
    },
    FindingStatus.UNVERIFIED: {
        FindingStatus.VALIDATED,
        FindingStatus.DROPPED,
        FindingStatus.REJECTED,
    },
    FindingStatus.APPROVED: {
        FindingStatus.CONFIRMED_DYNAMIC,
        FindingStatus.FALSE_POSITIVE_DYNAMIC,
        FindingStatus.REJECTED,
    },
    # Terminal states.
    FindingStatus.DROPPED: set(),
    FindingStatus.REJECTED: set(),
    FindingStatus.CONFIRMED_DYNAMIC: set(),
    FindingStatus.FALSE_POSITIVE_DYNAMIC: set(),
}


def transition(f: Finding, to: FindingStatus, note: str | None = None) -> Finding:
    """Return a copy of `f` moved to status `to`, raising IllegalTransition if not allowed."""
    allowed = ALLOWED_TRANSITIONS.get(f.status, set())
    if to not in allowed:
        raise IllegalTransition(f.status, to)
    update: dict[str, object] = {"status": to}
    if note is not None:
        update["validation_note"] = note
    return f.model_copy(update=update)
