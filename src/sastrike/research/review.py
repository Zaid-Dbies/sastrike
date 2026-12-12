"""Research Center: review (approve/reject/skip) suggestions surfaced by a research run.

Nothing is adopted here: `decide` only records the user's call on a suggestion
that already exists in the store.
- `approve` -> status `approved` (queued for adoption by `sastrike.kb.adopt`).
- `reject` -> status `rejected`; from then on `store.is_rejected(suggestion.content_hash)` is True, so
  a future research run that produces the same content again drops it before it is ever shown.
- `skip` -> status unchanged (still `new`, so it comes back next `sastrike research review`).

An unknown `suggestion_id` is reported as `None` rather than raising, so callers (the CLI loop) can
treat "not found" the same for every decision."""

from __future__ import annotations

from typing import Literal

from sastrike.research.schemas import Suggestion
from sastrike.research.store import ResearchStore

Decision = Literal["approve", "reject", "skip"]

_STATUS_FOR_DECISION: dict[str, str] = {"approve": "approved", "reject": "rejected"}


def _find(store: ResearchStore, suggestion_id: str) -> Suggestion | None:
    return next((s for s in store.suggestions() if s.id == suggestion_id), None)


def decide(store: ResearchStore, suggestion_id: str, decision: Decision) -> Suggestion | None:
    """Apply `decision` to the suggestion `suggestion_id` and return it as it now stands (or `None` if
    no suggestion has that id). `skip` reads the suggestion back without writing anything."""
    if decision == "skip":
        return _find(store, suggestion_id)
    if not store.set_status(suggestion_id, _STATUS_FOR_DECISION[decision]):
        return None
    return _find(store, suggestion_id)
