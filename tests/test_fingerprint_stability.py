"""One fingerprint recipe — the identity of a bug must not depend on how a model or an engine
worded it (engines name the same bug differently).

Identity = family_name(category) | path | normalized REAL line (from the redacted view) | the index's
enclosing symbol (| advisory id | package@version for SCA). Model-chosen category spelling, symbol and
snippet are not hashed; the engine rule id and CWE are not hashed. fingerprint_loc adds the line.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from sastrike.agents.sast import SastAgent
from sastrike.agents.schemas import FindingDraft, SastResult
from sastrike.contracts.codeindex import Symbol, SymbolKind
from sastrike.contracts.finding import Location, compute_fingerprints
from sastrike.contracts.index import Language
from sastrike.index.db import CodeIndexDB
from sastrike.index.fingerprint import fingerprint_is_final
from sastrike.redaction.snippets import SnippetSource

CONTROLLER = """<?php
class UserController {
    public function show($id) {
        $sql = "SELECT * FROM users WHERE id = " . $id;
        return DB::select($sql);
    }
}
"""

# the same file after an unrelated edit pushed the method down three lines
CONTROLLER_SHIFTED = "<?php\n// a\n// b\n// c\n" + CONTROLLER.split("\n", 1)[1]

PATH = "app/Http/Controllers/UserController.php"


def _symbol(start: int, end: int) -> Symbol:
    return Symbol(
        id=f"sym-show-{start}", stack=None, language=Language.PHP, kind=SymbolKind.METHOD, name="show",
        qualified_name="UserController::show", location=Location(path=PATH, start_line=start, end_line=end),
        parser="tree-sitter",
    )


def _draft(**over) -> FindingDraft:
    base = {
        "category": "sqli", "cwe": "CWE-89", "owasp_2021": "A03:2021",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 9.1,
        "severity": "high", "confidence": "high", "title": "SQL injection in show", "description": "d",
        "path": PATH, "start_line": 4, "symbol": "UserController::show",
        "snippet": '$sql = "SELECT * FROM users WHERE id = " . $id;',
    }
    base.update(over)
    return FindingDraft(**base)


def _agent(tmp_path: Path, source: str, sym: Symbol, name: str = "run") -> SastAgent:
    run_dir = tmp_path / name
    red = run_dir / "redacted" / PATH
    red.parent.mkdir(parents=True)
    red.write_text(source, encoding="utf-8")
    db = CodeIndexDB(run_dir / "index.sqlite")
    db.upsert_symbols([sym])
    run = SimpleNamespace(run_id=name, run_dir=run_dir, bus=None, router=None)
    agent = SastAgent.__new__(SastAgent)  # skip Agent.__init__ (bus/router not needed to convert drafts)
    agent.run, agent.aset, agent.redacted_root, agent.db = run, None, run_dir / "redacted", db
    return agent


def _ctx():
    return SimpleNamespace(slice_id="s1", stack="php-laravel")


def test_same_bug_different_model_wording_same_identity(tmp_path):
    agent = _agent(tmp_path, CONTROLLER, _symbol(3, 6))
    a = agent._draft_to_finding(_draft(), _ctx(), SastResult(findings=[]))
    b = agent._draft_to_finding(
        _draft(
            category="nosqli",  # same family as sqli
            cwe="CWE-943",
            symbol="show",  # the model named the method differently
            snippet='$sql = "SELECT *   FROM users WHERE id = "',  # and quoted a partial, re-spaced line
            title="Raw query built from the id parameter",
        ),
        _ctx(), SastResult(findings=[]),
    )
    assert a.fingerprint == b.fingerprint
    assert a.fingerprint_loc == b.fingerprint_loc
    assert a.extra["fingerprint_line_source"] == "redacted"
    assert fingerprint_is_final(a, snippets=SnippetSource(agent.redacted_root), db=agent.db)
    assert fingerprint_is_final(b, snippets=SnippetSource(agent.redacted_root), db=agent.db)


def test_same_bug_moved_lines_same_identity_different_loc(tmp_path):
    before = _agent(tmp_path, CONTROLLER, _symbol(3, 6), name="run1")
    after = _agent(tmp_path, CONTROLLER_SHIFTED, _symbol(6, 9), name="run2")
    a = before._draft_to_finding(_draft(start_line=4), _ctx(), SastResult(findings=[]))
    b = after._draft_to_finding(_draft(start_line=7), _ctx(), SastResult(findings=[]))
    assert a.fingerprint == b.fingerprint
    assert a.fingerprint_loc != b.fingerprint_loc


def test_different_real_line_is_a_different_bug(tmp_path):
    agent = _agent(tmp_path, CONTROLLER, _symbol(3, 6))
    a = agent._draft_to_finding(_draft(start_line=4), _ctx(), SastResult(findings=[]))
    b = agent._draft_to_finding(_draft(start_line=5), _ctx(), SastResult(findings=[]))
    assert a.fingerprint != b.fingerprint


def test_engines_that_name_the_same_bug_differently_collapse():
    # Bandit B602 files it as "command-injection"/CWE-78, an AI as "shell"/CWE-77, opengrep under its own
    # rule id: same family, same real line, same index symbol -> one identity.
    line = "subprocess.call(cmd, shell=True)"
    common = {"path": "app/run.py", "start_line": 12, "real_line": line, "symbol": "run"}
    fp1 = compute_fingerprints(category="command-injection", cwe="CWE-78", rule_id="B602", **common)
    fp2 = compute_fingerprints(category="shell", cwe="CWE-77", rule_id="ai-sast.shell", **common)
    fp3 = compute_fingerprints(category="code-injection", cwe=None, rule_id="python.lang.x", **common)
    assert fp1 == fp2 == fp3
    assert fp1.line_source == "redacted"


def test_sca_advisory_and_package_are_in_the_identity():
    common = {"category": "dependency", "cwe": None, "path": "composer.lock", "start_line": 1, "real_line": "{"}
    a = compute_fingerprints(advisory_id="GHSA-aaaa", package="laravel/framework@8.0.0", **common)
    b = compute_fingerprints(advisory_id="GHSA-bbbb", package="laravel/framework@8.0.0", **common)
    c = compute_fingerprints(advisory_id="GHSA-aaaa", package="guzzlehttp/guzzle@7.0.0", **common)
    assert len({a[0], b[0], c[0]}) == 3


def test_snippet_fallback_is_recorded_when_no_redacted_view():
    fp = compute_fingerprints(category="sqli", cwe="CWE-89", path="a.php", start_line=3, snippet="  $q  =  1;")
    assert fp.line_source == "snippet"
    fp2 = compute_fingerprints(category="sqli", cwe="CWE-89", path="a.php", start_line=3, real_line="$q = 1;")
    assert fp2.line_source == "redacted"
    assert fp[0] == fp2[0]  # same normalized text either way


def test_no_line_text_falls_back_to_line_number():
    """A file with no redacted view (outside the analysis set): no line text is available, so two
    different findings of one family in that file must not collapse — the line number is used."""
    a = compute_fingerprints(category="xss", cwe=None, path="tests/t.php", start_line=3)
    b = compute_fingerprints(category="xss", cwe=None, path="tests/t.php", start_line=9)
    assert a.line_source == "line-number"
    assert a[0] != b[0]


# ---------------------------------------------------------------- KB migration fallback (one release)


def _legacy_verdict(**over):
    from datetime import UTC, datetime

    from sastrike.kb.store import Verdict

    base = {
        "fingerprint": "old-recipe-fp", "rule_id": "ai-sast.sqli", "category": "sqli", "engine": "ai-sast",
        "path": PATH, "start_line": 4, "decision": "not_a_bug", "code_hash": "h", "run_id": "old-run",
        "decided_at": datetime(2026, 9, 1, tzinfo=UTC), "recipe": None,  # recorded before recipe versions
    }
    base.update(over)
    return Verdict(**base)


def test_kb_fallback_finds_a_verdict_recorded_under_the_old_recipe(tmp_path):
    from sastrike.contracts.finding import normalize_snippet
    from sastrike.kb.filter import _latest_verdict
    from sastrike.kb.store import ProjectKB

    agent = _agent(tmp_path, CONTROLLER, _symbol(3, 6))
    f = agent._draft_to_finding(_draft(category="nosqli"), _ctx(), SastResult(findings=[]))
    view = SnippetSource(agent.redacted_root)
    kb = ProjectKB.open(tmp_path / "kb.sqlite")
    try:
        kb.record(_legacy_verdict())  # category 'sqli' — same family as 'nosqli'
        assert kb.latest(f.fingerprint) is None  # the old fingerprint no longer matches...
        v = _latest_verdict(kb, f, view)  # ...but (path, family, normalized line) does
        assert v is not None and v.fingerprint == "old-recipe-fp"

        line = normalize_snippet(view.line(PATH, 4))
        # a different family on the same line, or a verdict whose line now shows other code: no match
        assert kb.latest_legacy(path=PATH, category="xss", normalized_line=line,
                                line_at=lambda n: view.line(PATH, n)) is None
        kb.record(_legacy_verdict(fingerprint="other", start_line=5, category="xss"))
        assert kb.latest_legacy(path=PATH, category="xss", normalized_line=line,
                                line_at=lambda n: view.line(PATH, n)) is None
        # an exact fingerprint match always wins over the fallback
        kb.record(_legacy_verdict(fingerprint=f.fingerprint, decision="real"))
        assert _latest_verdict(kb, f, view).decision == "real"
    finally:
        kb.close()


def test_kb_fallback_never_matches_old_sca_verdicts(tmp_path):
    from sastrike.kb.store import ProjectKB

    kb = ProjectKB.open(tmp_path / "kb.sqlite")
    try:
        kb.record(_legacy_verdict(category="dependency", path="requirements.txt", start_line=1))
        assert kb.latest_legacy(path="requirements.txt", category="dependency", normalized_line="django==2.0.0",
                                line_at=lambda n: "django==2.0.0") is None
    finally:
        kb.close()


def test_engine_finding_finalized_by_the_builder_collapses_with_the_ai_finding(tmp_path):
    """Opengrep files it as 'tainted-sql-string'→sqli with its own rule id and CWE; the builder applies the
    recipe last (after the redacted-view scrub) with the index symbol — same identity as the AI's."""
    from sastrike.contracts.finding import Engine, Finding
    from sastrike.engine.base import EngineResult, failed_run
    from sastrike.index.builder import _finalize_fingerprints

    agent = _agent(tmp_path, CONTROLLER, _symbol(3, 6))
    ai = agent._draft_to_finding(_draft(), _ctx(), SastResult(findings=[]))
    engine_f = Finding(
        id="e1", fingerprint="provisional", fingerprint_loc="provisional", engine=Engine.OPENGREP,
        rule_id="php.lang.security.injection.tainted-sql-string", category="sqli", title="t", description="d",
        cwe="CWE-89", severity="high", confidence="medium",
        location=Location(path=PATH, start_line=4, symbol="show"), snippet="anything the engine quoted",
        run_id="run",
    )
    result = EngineResult(run=failed_run("opengrep", None, 0, "x"), findings=[engine_f])
    final = _finalize_fingerprints(result, SnippetSource(agent.redacted_root), agent.db).findings[0]
    assert final.fingerprint == ai.fingerprint
    assert fingerprint_is_final(final, snippets=SnippetSource(agent.redacted_root), db=agent.db)


DUPLICATED = """<?php
class UserController {
    public function store(Request $request) {
        $user->update($request->all());
    }
    public function update(Request $request) {
        $user->update($request->all());
    }
}
"""


def test_kb_verdict_on_one_method_never_attaches_to_the_same_line_in_another(tmp_path):
    """The same line in store() and update(). A verdict recorded
    under the NEW recipe for store()'s line must not be picked up for update()'s finding — and a legacy
    verdict whose recorded line now sits in a different method must not either."""
    from datetime import UTC, datetime

    from sastrike.kb.filter import _latest_verdict
    from sastrike.kb.store import ProjectKB, Verdict

    store_sym = Symbol(id="s-store", stack=None, language=Language.PHP, kind=SymbolKind.METHOD, name="store",
                       qualified_name="UserController::store",
                       location=Location(path=PATH, start_line=3, end_line=5), parser="tree-sitter")
    agent = _agent(tmp_path, DUPLICATED, store_sym)
    agent.db.upsert_symbols([Symbol(
        id="s-update", stack=None, language=Language.PHP, kind=SymbolKind.METHOD, name="update",
        qualified_name="UserController::update", location=Location(path=PATH, start_line=6, end_line=8),
        parser="tree-sitter",
    )])
    in_store = agent._draft_to_finding(_draft(category="mass-assignment", start_line=4), _ctx(),
                                       SastResult(findings=[]))
    in_update = agent._draft_to_finding(_draft(category="mass-assignment", start_line=7), _ctx(),
                                        SastResult(findings=[]))
    assert in_store.fingerprint != in_update.fingerprint

    view = SnippetSource(agent.redacted_root)
    kb = ProjectKB.open(tmp_path / "kb.sqlite")
    try:
        when = datetime(2026, 9, 27, tzinfo=UTC)
        kb.record(Verdict(  # a NEW-recipe verdict on store()'s finding
            fingerprint=in_store.fingerprint, rule_id="r", category="mass-assignment", engine="ai-sast",
            path=PATH, start_line=4, decision="real", run_id="r1", decided_at=when,
        ))
        assert _latest_verdict(kb, in_store, view, agent.db).decision == "real"
        assert _latest_verdict(kb, in_update, view, agent.db) is None

        kb.record(_legacy_verdict(category="mass-assignment", start_line=4))  # legacy, recorded in store()
        assert _latest_verdict(kb, in_update, view, agent.db) is None  # different enclosing symbol
        kb.record(_legacy_verdict(fingerprint="old-2", category="mass-assignment", start_line=7))
        assert _latest_verdict(kb, in_update, view, agent.db).fingerprint == "old-2"
    finally:
        kb.close()


def test_kb_written_before_recipe_versions_is_migrated_and_its_rows_are_legacy(tmp_path):
    import sqlite3
    from datetime import UTC, datetime

    from sastrike.contracts.finding import FINGERPRINT_RECIPE
    from sastrike.kb.store import ProjectKB

    path = tmp_path / "old.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript("""
    CREATE TABLE verdicts (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        fingerprint TEXT NOT NULL, rule_id TEXT NOT NULL, category TEXT NOT NULL, engine TEXT NOT NULL,
        path TEXT NOT NULL, start_line INTEGER NOT NULL, symbol TEXT, stack TEXT,
        decision TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', code_hash TEXT,
        run_id TEXT NOT NULL, decided_at TEXT NOT NULL
    );
    INSERT INTO verdicts (fingerprint, rule_id, category, engine, path, start_line, decision, run_id, decided_at)
    VALUES ('old', 'r', 'sqli', 'ai-sast', 'a.php', 3, 'real', 'r0', '2026-09-01T00:00:00+00:00');
    """)
    conn.commit()
    conn.close()

    kb = ProjectKB.open(path)
    try:
        assert kb.latest("old").recipe is None
        assert kb.latest_legacy(path="a.php", category="sqli", normalized_line="$q = 1;",
                                line_at=lambda n: "$q  = 1;").fingerprint == "old"
        kb.record(_legacy_verdict(fingerprint="new", path="a.php", start_line=3, recipe=FINGERPRINT_RECIPE,
                                  decided_at=datetime(2026, 9, 28, tzinfo=UTC)))
        assert kb.latest("new").recipe == FINGERPRINT_RECIPE
        # the newer, current-recipe verdict is never used as a fallback
        assert kb.latest_legacy(path="a.php", category="sqli", normalized_line="$q = 1;",
                                line_at=lambda n: "$q = 1;").fingerprint == "old"
    finally:
        kb.close()
