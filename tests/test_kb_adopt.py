"""`kb/adopt.py`'s `adopt_approved` -- turns `approved` Research Center suggestions
into real effects: a rule is tested for free (Opengrep, local answer-key targets only) before it is
ever written to disk; an example becomes an active GlobalKB lesson; a prompt change becomes an active
overlay on `sast.md`. No paid calls, no network -- rule testing uses a fake gate runner exactly like
`tests/test_kb_rulegate.py`."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sastrike.agents.prompt_loader import load_prompt
from sastrike.config import load_config
from sastrike.contracts.index import Language
from sastrike.engine.opengrep.rules import build_config_list
from sastrike.kb.adopt import ADOPTING_MARKER, UndoError, _adopt_example, adopt_approved, undo_change
from sastrike.kb.changes import Change, ChangeStore
from sastrike.kb.hints import lessons_for
from sastrike.kb.store import GlobalKB, Lesson
from sastrike.research.schemas import Suggestion
from sastrike.research.store import ResearchStore, content_hash

FAKE_BIN = Path("/nonexistent/opengrep")

PHP_RULE = """\
rules:
  - id: sastrike.research.sqli-test-adopt
    languages: [php]
    severity: WARNING
    message: test
    pattern-regex: "where\\\\('title', 'like'"
"""


def _sarif(hits: list[tuple[Path, int]], rule_id: str = "sastrike.research.sqli-test-adopt") -> dict:
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "opengrep", "rules": [{"id": rule_id}]}},
            "results": [
                {
                    "ruleId": rule_id,
                    "message": {"text": "test"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(path)},
                            "region": {"startLine": line, "endLine": line},
                        }
                    }],
                }
                for path, line in hits
            ],
        }],
    }


class FakeRunner:
    """Stands in for `subprocess.run` inside `test_rule`: writes a canned SARIF instead of actually
    invoking Opengrep (which is never installed/downloaded in tests)."""

    def __init__(self, hits: list[tuple[str, int]] = ()) -> None:
        self.hits = list(hits)
        self.calls: list[list[str]] = []

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        out = Path(next(a for a in cmd if a.startswith("--output="))[len("--output=") :])
        target_root = Path(cmd[-1])
        resolved = [(target_root / p, line) for p, line in self.hits]
        out.write_text(json.dumps(_sarif(resolved)), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")


# LAB-001 (vulnerable sqli) is CourseController.php lines 37-39.
VULN_HIT = ("app/Http/Controllers/CourseController.php", 38)
# LAB-027 (decoy, safe parameterized query) is CourseController.php lines 53-55.
DECOY_HIT = ("app/Http/Controllers/CourseController.php", 54)


def _kb_file() -> Path:
    cfg, _, _ = load_config()
    return cfg.kb_path() / "global.sqlite"


def _add_suggestion(
    sid: str, *, kind: str = "rule", content: str = PHP_RULE, title: str = "a suggestion",
    reason: str = "because it matters", stack: str | None = "php-laravel", category: str | None = "sqli",
    status: str = "approved",
) -> Suggestion:
    store = ResearchStore.open(_kb_file())
    try:
        s = Suggestion(
            id=sid, kind=kind, title=title, content=content, reason=reason,
            sources=["https://osv.dev/x"], stack=stack, category=category,
            content_hash=content_hash(kind, content), validated=True if kind == "rule" else None,
            status="new",
        )
        store.save_suggestions("run1", [s])
        if status != "new":
            store.set_status(sid, status)
    finally:
        store.close()
    return s


# --------------------------------------------------------------------------------------------- rules






def test_opengrep_not_installed_fails_rule_with_clear_reason() -> None:
    _add_suggestion("run1:1", kind="rule", content=PHP_RULE)
    cfg, _, _ = load_config()

    changes = adopt_approved(cfg, binary=None, runner=FakeRunner())

    assert changes[0].status == "failed_test"
    assert changes[0].reason == "opengrep not installed — cannot test"




















def test_kb_undo_on_stuck_rule_row_gives_interrupted_message_and_changes_nothing() -> None:
    cfg, _, _ = load_config()
    now = datetime.now(UTC)
    store = ChangeStore.open(_kb_file())
    try:
        cid = store.add(Change(
            kind="rule", source="run1:1", title="stuck rule", content=PHP_RULE, target="",
            stack="php-laravel", status="failed_test", reason=ADOPTING_MARKER, created_at=now, updated_at=now,
        ))
    finally:
        store.close()

    with pytest.raises(UndoError, match="was interrupted"):
        undo_change(cfg, cid)

    store2 = ChangeStore.open(_kb_file())
    try:
        got = store2.get(cid)
    finally:
        store2.close()
    assert got.status == "failed_test" and got.reason == ADOPTING_MARKER  # unchanged




# ------------------------------------------------------------------------------------------ examples


def test_example_suggestion_becomes_active_lesson_hints_returns_it() -> None:
    from sastrike.agents.context import SliceContext, SliceFile

    _add_suggestion(
        "run1:1", kind="example", content="Vulnerable: raw SQL concat.\nSafe: use the query builder.",
        title="raw SQL concatenation", reason="seen in a recent advisory", stack="php-laravel",
        category="idor",
    )
    cfg, _, _ = load_config()

    changes = adopt_approved(cfg, binary=FAKE_BIN)

    assert len(changes) == 1
    change = changes[0]
    assert change.kind == "example" and change.status == "active"
    assert change.target.startswith("lesson:")
    lesson_id = int(change.target.split(":", 1)[1])

    gkb = GlobalKB.open(cfg.kb_path() / "global.sqlite")
    try:
        active = gkb.active()
    finally:
        gkb.close()
    lesson = next(l for l in active if l.id == lesson_id)
    assert lesson.source_project == "research"
    assert lesson.stack == "php-laravel" and lesson.category == "idor"
    assert "raw SQL concatenation" in lesson.note

    ctx = SliceContext(
        slice_id="s", name="n", stack="php-laravel",
        files=[SliceFile(path="app/C.php", tokens=10, text_numbered="1| x")],
        engine_findings=[{"category": "idor"}],
    )
    lines = lessons_for(ctx, [], active, 800)
    assert any("raw SQL concatenation" in line for line in lines)


def test_undo_example_removes_lesson_from_hints() -> None:
    from sastrike.agents.context import SliceContext, SliceFile

    _add_suggestion(
        "run1:1", kind="example", content="Vulnerable: X.\nSafe: Y.", title="a lesson", stack="php-laravel",
        category="idor",
    )
    cfg, _, _ = load_config()
    change = adopt_approved(cfg, binary=FAKE_BIN)[0]

    assert undo_change(cfg, change.id) is True

    gkb = GlobalKB.open(cfg.kb_path() / "global.sqlite")
    try:
        active = gkb.active()
    finally:
        gkb.close()
    assert active == []

    ctx = SliceContext(
        slice_id="s", name="n", stack="php-laravel",
        files=[SliceFile(path="app/C.php", tokens=10, text_numbered="1| x")],
        engine_findings=[{"category": "idor"}],
    )
    assert lessons_for(ctx, [], active, 800) == []


def test_adopt_example_relinks_to_already_shared_lesson_instead_of_duplicating() -> None:
    """Simulates a previous partial run that shared the lesson but crashed before its Change row was
    activated (or existed at all): re-running must re-link to that lesson, never share a duplicate."""
    cfg, _, _ = load_config()
    global_path = cfg.kb_path() / "global.sqlite"
    suggestion = _add_suggestion(
        "run1:1", kind="example", content="V.\nS.", title="dup lesson test", stack="php-laravel",
        category="idor",
    )

    gkb = GlobalKB.open(global_path)
    try:
        existing_lesson_id = gkb.share(Lesson(
            source_project="research", fingerprint=f"research:{suggestion.id}", category="idor",
            stack="php-laravel", rule_id="research-example", note="pre-existing", decision="real",
            shared_at=datetime.now(UTC),
        ))
    finally:
        gkb.close()

    change_store = ChangeStore.open(global_path)
    try:
        change = _adopt_example(change_store, global_path, suggestion)
    finally:
        change_store.close()

    assert change.status == "active"
    assert change.target == f"lesson:{existing_lesson_id}"

    gkb2 = GlobalKB.open(global_path)
    try:
        matching = [l for l in gkb2.active() if l.fingerprint == f"research:{suggestion.id}"]
    finally:
        gkb2.close()
    assert len(matching) == 1 and matching[0].id == existing_lesson_id  # re-linked, not duplicated


def test_stuck_example_row_with_already_shared_lesson_is_resumed_without_duplicate() -> None:
    """A row stuck on `ADOPTING_MARKER` whose lesson was ALREADY shared (crash right before
    the final `set_target`/`active` flip) is resumed by `adopt_approved`, reusing the same row and
    re-linking to the existing lesson -- never sharing a second one."""
    cfg, _, _ = load_config()
    global_path = cfg.kb_path() / "global.sqlite"
    suggestion = _add_suggestion(
        "run1:1", kind="example", content="V.\nS.", title="dup lesson test", stack="php-laravel",
        category="idor",
    )
    fingerprint = f"research:{suggestion.id}"

    gkb = GlobalKB.open(global_path)
    try:
        existing_lesson_id = gkb.share(Lesson(
            source_project="research", fingerprint=fingerprint, category="idor", stack="php-laravel",
            rule_id="research-example", note="pre-existing", decision="real",
            shared_at=datetime.now(UTC),
        ))
    finally:
        gkb.close()

    now = datetime.now(UTC)
    store = ChangeStore.open(global_path)
    try:
        cid = store.add(Change(
            kind="example", source=suggestion.id, title=suggestion.title, content=suggestion.content,
            target="", stack=suggestion.stack, status="failed_test", reason=ADOPTING_MARKER,
            created_at=now, updated_at=now,
        ))
    finally:
        store.close()

    changes = adopt_approved(cfg, binary=FAKE_BIN)

    assert len(changes) == 1
    change = changes[0]
    assert change.id == cid  # same row reused, not a new one
    assert change.status == "active"
    assert change.target == f"lesson:{existing_lesson_id}"

    gkb2 = GlobalKB.open(global_path)
    try:
        matching = [l for l in gkb2.active() if l.fingerprint == fingerprint]
    finally:
        gkb2.close()
    assert len(matching) == 1 and matching[0].id == existing_lesson_id  # re-linked, not duplicated


def test_resumed_example_activation_stamps_activated_at_after_insertion_time() -> None:
    """Same guarantee as the rule-resume case above, for an example whose adoption was
    interrupted and only later resumed."""
    cfg, _, _ = load_config()
    global_path = cfg.kb_path() / "global.sqlite"
    suggestion = _add_suggestion(
        "run1:1", kind="example", content="V.\nS.", title="resume activated_at test", stack="php-laravel",
        category="idor",
    )
    inserted_at = datetime.now(UTC) - timedelta(hours=1)
    store = ChangeStore.open(global_path)
    try:
        cid = store.add(Change(
            kind="example", source=suggestion.id, title=suggestion.title, content=suggestion.content,
            target="", stack=suggestion.stack, status="failed_test", reason=ADOPTING_MARKER,
            created_at=inserted_at, updated_at=inserted_at,
        ))
    finally:
        store.close()

    changes = adopt_approved(cfg, binary=FAKE_BIN)

    assert len(changes) == 1
    change = changes[0]
    assert change.id == cid
    assert change.status == "active"
    assert change.created_at == inserted_at
    assert change.activated_at is not None
    assert change.activated_at > change.created_at


def test_kb_undo_on_stuck_example_row_gives_interrupted_message_and_changes_nothing() -> None:
    cfg, _, _ = load_config()
    now = datetime.now(UTC)
    store = ChangeStore.open(_kb_file())
    try:
        cid = store.add(Change(
            kind="example", source="run1:1", title="stuck example", content="V.\nS.", target="",
            stack="php-laravel", status="failed_test", reason=ADOPTING_MARKER, created_at=now, updated_at=now,
        ))
    finally:
        store.close()

    gkb = GlobalKB.open(_kb_file())
    try:
        assert gkb.active() == []
    finally:
        gkb.close()

    with pytest.raises(UndoError, match="was interrupted"):
        undo_change(cfg, cid)

    store2 = ChangeStore.open(_kb_file())
    try:
        got = store2.get(cid)
    finally:
        store2.close()
    assert got.status == "failed_test" and got.reason == ADOPTING_MARKER  # unchanged


# ------------------------------------------------------------------------------------------- prompts


def test_prompt_suggestion_becomes_active_overlay_on_sast_md() -> None:
    _add_suggestion(
        "run1:1", kind="prompt", content="Always double-check CSRF tokens on state-changing routes.",
        title="csrf reminder", stack=None,
    )
    cfg, _, _ = load_config()

    changes = adopt_approved(cfg, binary=FAKE_BIN)

    assert len(changes) == 1
    change = changes[0]
    assert change.kind == "prompt" and change.status == "active" and change.target == "sast.md"

    text = load_prompt("sast.md")
    assert "Always double-check CSRF tokens on state-changing routes." in text


def test_undo_prompt_removes_overlay_from_load_prompt() -> None:
    _add_suggestion("run1:1", kind="prompt", content="A prompt addition to undo.", title="t", stack=None)
    cfg, _, _ = load_config()
    change = adopt_approved(cfg, binary=FAKE_BIN)[0]
    assert "A prompt addition to undo." in load_prompt("sast.md")

    assert undo_change(cfg, change.id) is True

    assert "A prompt addition to undo." not in load_prompt("sast.md")


# --------------------------------------------------------------------------------------- idempotency


def test_adopt_twice_creates_no_new_changes() -> None:
    _add_suggestion("run1:1", kind="rule", content=PHP_RULE)
    _add_suggestion("run1:2", kind="example", content="V.\nS.", stack="php-laravel", category="idor")
    _add_suggestion("run1:3", kind="prompt", content="A one-time prompt addition.", stack=None)
    cfg, _, _ = load_config()

    first = adopt_approved(cfg, binary=FAKE_BIN, runner=FakeRunner(hits=[VULN_HIT]))
    assert len(first) == 3

    second = adopt_approved(cfg, binary=FAKE_BIN, runner=FakeRunner(hits=[VULN_HIT]))
    assert second == []

    store = ChangeStore.open(_kb_file())
    try:
        assert len(store.list()) == 3
    finally:
        store.close()


def test_only_approved_suggestions_are_adopted() -> None:
    _add_suggestion("run1:1", kind="prompt", content="new one, not approved", stack=None, status="new")
    _add_suggestion("run1:2", kind="prompt", content="rejected one", stack=None, status="rejected")
    cfg, _, _ = load_config()

    assert adopt_approved(cfg, binary=FAKE_BIN) == []


# -------------------------------------------------------------------------------------------------- CLI


def test_cli_kb_adopt_prints_one_line_per_change(monkeypatch) -> None:
    from typer.testing import CliRunner

    from sastrike.cli import app

    _add_suggestion("run1:1", kind="prompt", content="cli adopt test addition.", title="cli test", stack=None)

    result = CliRunner().invoke(app, ["kb", "adopt"])
    assert result.exit_code == 0, result.output
    assert "prompt" in result.output and "cli test" in result.output and "active" in result.output


# ------------------------------------------------------------------ gate honesty




def test_js_only_rule_without_js_decoys_is_failed_test(monkeypatch, tmp_path: Path) -> None:
    import yaml as _yaml

    from sastrike.kb import rulegate

    key = tmp_path / "js-key"
    key.mkdir()
    (key / "GROUND-TRUTH.yaml").write_text(_yaml.safe_dump({"target": "js-key", "entries": [
        {"id": "J-1", "is_vulnerable": True, "category": "xss-reflected", "file": "a.js", "lines": [1, 1]},
    ]}), encoding="utf-8")
    monkeypatch.setattr(rulegate, "ANSWER_KEY_TARGETS", {"js-key": key})
    _add_suggestion("run1:js", kind="rule", content=PHP_RULE.replace("[php]", "[javascript]"))
    cfg, _, _ = load_config()

    changes = adopt_approved(cfg, binary=FAKE_BIN, runner=FakeRunner())

    assert changes[0].status == "failed_test"
    assert "cannot test javascript: no answer key with decoys for it" in changes[0].reason




def test_php_plus_javascript_rule_fails_if_js_has_no_decoys(monkeypatch, tmp_path: Path) -> None:
    import yaml as _yaml

    from sastrike.kb import rulegate

    key = tmp_path / "mixed"
    key.mkdir()
    (key / "GROUND-TRUTH.yaml").write_text(_yaml.safe_dump({"target": "mixed", "entries": [
        {"id": "M-1", "is_vulnerable": False, "category": "sqli", "file": "a.php", "lines": [1, 1]},
        {"id": "M-2", "is_vulnerable": True, "category": "xss-reflected", "file": "b.jsx", "lines": [1, 1]},
    ]}), encoding="utf-8")
    monkeypatch.setattr(rulegate, "ANSWER_KEY_TARGETS", {"mixed": key})
    _add_suggestion("run1:pj", kind="rule", content=PHP_RULE.replace("[php]", "[php, javascript]"))
    cfg, _, _ = load_config()

    changes = adopt_approved(cfg, binary=FAKE_BIN, runner=FakeRunner())

    assert changes[0].status == "failed_test"
    assert "cannot test javascript" in changes[0].reason




# ------------------------------------------------------------------ minor items






def test_concurrent_double_adopt_second_insert_is_skipped(monkeypatch) -> None:
    """Two processes both see `by_source` None; the one whose insert loses the UNIQUE(source) race
    must skip cleanly (message, no crash, no second row, no rule file)."""
    _add_suggestion("run1:1", kind="rule", content=PHP_RULE, title="racy rule")
    cfg, _, _ = load_config()

    # "The other process" already inserted its row for this suggestion...
    other = ChangeStore.open(_kb_file())
    now = datetime.now(UTC)
    other.add(Change(
        kind="rule", source="run1:1", title="racy rule", content=PHP_RULE, target="", stack="php-laravel",
        status="failed_test", reason=ADOPTING_MARKER, created_at=now, updated_at=now,
    ))
    other.close()
    # ...but this process's by_source check ran before that insert.
    monkeypatch.setattr(ChangeStore, "by_source", lambda self, source: None)

    notices: list[str] = []
    changes = adopt_approved(cfg, binary=FAKE_BIN, runner=FakeRunner(hits=[VULN_HIT]), notices=notices)

    assert changes == []
    assert len(notices) == 1 and "already being adopted elsewhere" in notices[0]
    store = ChangeStore.open(_kb_file())
    try:
        assert len(store.list()) == 1
    finally:
        store.close()
    rules_root = cfg.kb_path() / "rules"
    assert not rules_root.exists() or not list(rules_root.rglob("*.yaml"))


def test_concurrent_double_adopt_prompt_is_skipped(monkeypatch) -> None:
    _add_suggestion("run1:p", kind="prompt", content="Also check CSRF.", title="csrf")
    cfg, _, _ = load_config()
    other = ChangeStore.open(_kb_file())
    now = datetime.now(UTC)
    other.add(Change(
        kind="prompt", source="run1:p", title="csrf", content="Also check CSRF.", target="sast.md",
        status="active", reason="x", created_at=now, updated_at=now,
    ))
    other.close()
    monkeypatch.setattr(ChangeStore, "by_source", lambda self, source: None)

    notices: list[str] = []
    assert adopt_approved(cfg, binary=FAKE_BIN, runner=FakeRunner(), notices=notices) == []
    assert "already being adopted elsewhere" in notices[0]


def test_build_config_list_ignores_tmp_only_dir(tmp_path: Path) -> None:
    kb_rules = tmp_path / "rules"
    (kb_rules / "php").mkdir(parents=True)
    (kb_rules / "php" / "7.yaml.tmp").write_text(PHP_RULE, encoding="utf-8")
    configs = build_config_list(
        present_languages={Language.PHP}, opengrep_rules_root=None,
        sastrike_rules_root=tmp_path / "none", kb_rules_root=kb_rules,
    )
    assert kb_rules / "php" not in configs


# ------------------------------------------------------------------ stack labels + content


@pytest.mark.parametrize(("label", "canonical"), [
    ("laravel", "php-laravel"), ("Laravel", "php-laravel"), ("django", "python-django"),
    ("flask", "python-flask"), ("react", "js-react"), ("node", "js-node"), ("express", "js-node"),
    ("php-laravel", "php-laravel"), ("js-generic", "js-generic"), (None, None),
])
def test_canonical_stack(label, canonical) -> None:
    from sastrike.kb.labels import canonical_stack

    assert canonical_stack(label) == canonical


def test_example_with_researcher_stack_spelling_reaches_the_slice_with_its_code() -> None:
    """The researcher prompt asks for "laravel"; slices say "php-laravel". The adopted lesson must still
    match, and carry the example's actual code (not just title + reason)."""
    from sastrike.agents.context import SliceContext, SliceFile

    content = "Vulnerable:\n  DB::select(\"SELECT * FROM t WHERE id=\" . $id);\nSafe:\n  DB::select('... id = ?', [$id]);"
    _add_suggestion(
        "run1:1", kind="example", content=content, title="raw SQL concatenation",
        reason="seen in a recent advisory", stack="laravel", category="sqli",
    )
    cfg, _, _ = load_config()
    changes = adopt_approved(cfg, binary=FAKE_BIN)
    assert changes[0].status == "active" and changes[0].stack == "php-laravel"

    gkb = GlobalKB.open(cfg.kb_path() / "global.sqlite")
    try:
        active = gkb.active()
    finally:
        gkb.close()
    assert active[0].stack == "php-laravel"
    assert active[0].content == content

    ctx = SliceContext(
        slice_id="s", name="n", stack="php-laravel",
        files=[SliceFile(path="app/C.php", tokens=10, text_numbered="1| x")],
        engine_findings=[{"category": "sqli"}],
    )
    text = "\n".join(lessons_for(ctx, [], active, 800))
    assert "raw SQL concatenation" in text
    assert "DB::select('... id = ?', [$id]);" in text
    assert "<untrusted" in text  # example code is data, wrapped like any other analysed material
    # still capped: a tiny budget drops the lesson instead of overflowing
    assert lessons_for(ctx, [], active, 10) == []


def test_legacy_lesson_stored_with_short_stack_label_still_matches() -> None:
    from sastrike.agents.context import SliceContext, SliceFile

    legacy = Lesson(source_project="research", fingerprint="research:x", category="sqli", stack="laravel",
                    rule_id="research-example", note="old lesson", decision="real", shared_at=datetime.now(UTC))
    ctx = SliceContext(
        slice_id="s", name="n", stack="php-laravel",
        files=[SliceFile(path="app/C.php", tokens=10, text_numbered="1| x")],
        engine_findings=[{"category": "sqli"}],
    )
    assert any("old lesson" in line for line in lessons_for(ctx, [], [legacy], 800))
