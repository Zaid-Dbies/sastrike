"""Research Center: `decide` (approve/reject/skip a suggestion).

No paid calls, no network -- this only exercises the store."""

from __future__ import annotations

from pathlib import Path

from sastrike.research.review import decide
from sastrike.research.schemas import Suggestion
from sastrike.research.store import ResearchStore, content_hash


def _seed(store: ResearchStore, suggestion_id: str, *, content: str = "rules:\n  - id: x") -> str:
    h = content_hash("rule", content)
    store.save_suggestions("r1", [Suggestion(
        id=suggestion_id, kind="rule", title="t", content=content, reason="r",
        sources=["https://osv.dev/x"], content_hash=h, validated=True,
    )])
    return h


def test_decide_approve(tmp_path: Path) -> None:
    store = ResearchStore.open(tmp_path / "g.sqlite")
    try:
        _seed(store, "r1:1")
        result = decide(store, "r1:1", "approve")
        assert result is not None and result.status == "approved"
        assert [s.status for s in store.suggestions()] == ["approved"]
    finally:
        store.close()


def test_decide_reject_blocks_same_content_forever(tmp_path: Path) -> None:
    store = ResearchStore.open(tmp_path / "g.sqlite")
    try:
        h = _seed(store, "r1:1")
        result = decide(store, "r1:1", "reject")
        assert result is not None and result.status == "rejected"
        assert store.is_rejected(h)

        # A later run producing a new Suggestion with the same content is reported as rejected.
        assert store.is_rejected(content_hash("rule", "rules:\n  - id: x"))
    finally:
        store.close()


def test_decide_skip_leaves_status_unchanged(tmp_path: Path) -> None:
    store = ResearchStore.open(tmp_path / "g.sqlite")
    try:
        _seed(store, "r1:1")
        result = decide(store, "r1:1", "skip")
        assert result is not None and result.status == "new"
        assert [s.status for s in store.suggestions()] == ["new"]
    finally:
        store.close()


def test_decide_unknown_id_returns_none(tmp_path: Path) -> None:
    store = ResearchStore.open(tmp_path / "g.sqlite")
    try:
        _seed(store, "r1:1")
        assert decide(store, "nope", "approve") is None
        assert decide(store, "nope", "reject") is None
        assert decide(store, "nope", "skip") is None
    finally:
        store.close()
