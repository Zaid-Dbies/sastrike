"""Human-readable memory labels for a finding's `extra["kb"]` marker (set by kb/filter.py), shared by
the report (report/inventory.py), `sastrike approve` (cli.py) and the pending payload
(orchestrator/approvals.py `PendingFinding.memory`). The dashboard (static/app.js `memoryLabel`)
mirrors these strings -- keep the two in sync."""

from __future__ import annotations

from datetime import datetime
from typing import Any

HIDDEN = "hidden"
CONFIRMED = "confirmed"
REJECTED_CODE_CHANGED = "rejected_code_changed"
REJECTED_UNVERIFIED = "rejected_unverified"


def memory_marker(extra: dict[str, Any]) -> dict[str, Any] | None:
    """`{"state", "decided_at", "note"}` from a finding's `extra["kb"]`, or None if memory never
    touched it."""
    kb = extra.get("kb")
    if not isinstance(kb, dict) or not kb.get("state"):
        return None
    return {"state": kb.get("state"), "decided_at": kb.get("decided_at"), "note": kb.get("note") or ""}


def _date(decided_at: str | None) -> str:
    if not decided_at:
        return "an earlier date"
    try:
        return datetime.fromisoformat(decided_at).strftime("%Y-%m-%d")
    except ValueError:
        return decided_at


def memory_label(marker: dict[str, Any] | None, *, approved_now: bool = False) -> str:
    """The label text (no leading separator), or "" for no marker / an unknown state.

    `approved_now=True` is for a finding the user has since approved in THIS run (the report's main
    table): a "you rejected this before" label alone would contradict the row it sits on, so it also
    says what happened this time."""
    if not marker:
        return ""
    state = marker.get("state")
    date = _date(marker.get("decided_at"))
    if state == CONFIRMED:
        return f"confirmed by you on {date}"
    if state == HIDDEN:
        return f"hidden: you rejected this on {date} and the code has not changed"
    if state == REJECTED_CODE_CHANGED:
        text = f"you rejected this on {date}, but the code has changed since"
    elif state == REJECTED_UNVERIFIED:
        text = f"you rejected this on {date}; Sastrike could not verify whether the code changed"
    else:
        return ""
    return text + ("; you approved it this time" if approved_now else "")


# Research suggestions name stacks the way people do ("laravel", "express"); slices and engine
# findings use the `Stack` enum values ("php-laravel", "js-node"). Exact-match hint retrieval
# (kb/hints.py) and adopted Change/Lesson rows go through this so the two vocabularies meet.
_STACK_ALIASES = {
    "laravel": "php-laravel",
    "django": "python-django",
    "flask": "python-flask",
    "react": "js-react",
    "node": "js-node",
    "nodejs": "js-node",
    "express": "js-node",
}


def canonical_stack(label: str | None) -> str | None:
    """`laravel` -> `php-laravel`, `django` -> `python-django`, `flask` -> `python-flask`,
    `react` -> `js-react`, `node`/`express` -> `js-node`; any other label unchanged (lowercased and
    trimmed); None/empty -> None."""
    if label is None:
        return None
    key = label.strip().lower()
    if not key:
        return None
    return _STACK_ALIASES.get(key, key)
