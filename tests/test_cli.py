"""CLI smoke tests: `analysis-set` and `runs list` against a tmp target/tmp runs dir. No network."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from sastrike.cli import app

runner = CliRunner()


def _make_target(tmp_path: Path) -> Path:
    root = tmp_path / "sample"
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text("print('hi')\n", encoding="utf-8")
    (root / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (root / "vendor").mkdir()
    (root / "vendor" / "lib.php").write_text("<?php // vendored\n", encoding="utf-8")
    return root


def test_analysis_set_command_shows_stacks_and_exclusions(tmp_path: Path) -> None:
    root = _make_target(tmp_path)
    result = runner.invoke(app, ["analysis-set", str(root)])
    assert result.exit_code == 0, result.output
    assert "Analysis set" in result.output
    assert "vendor" in result.output


def test_analysis_set_command_errors_on_missing_path(tmp_path: Path) -> None:
    result = runner.invoke(app, ["analysis-set", str(tmp_path / "does-not-exist")])
    assert result.exit_code == 1


def test_runs_list_empty_dir(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SASTRIKE_CONFIG_DIR", str(Path(__file__).resolve().parents[1] / "config"))
    empty_runs = tmp_path / "no-runs-here"

    import sastrike.cli as cli_module

    orig_load_config = cli_module.load_config

    def _patched_load_config():
        cfg, models_cfg, settings = orig_load_config()
        cfg.runs_dir = str(empty_runs)
        return cfg, models_cfg, settings

    monkeypatch.setattr(cli_module, "load_config", _patched_load_config)

    result = runner.invoke(app, ["runs", "list"])
    assert result.exit_code == 0
    assert "Runs" in result.output


def test_runs_list_shows_existing_manifest(tmp_path: Path, monkeypatch) -> None:
    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "20260101-000000-abcdef"
    run_dir.mkdir(parents=True)
    manifest = {
        "run_id": "20260101-000000-abcdef",
        "target_root": "/tmp/x",
        "target_name": "x",
        "created_at": "2026-01-01T00:00:00Z",
        "status": "completed",
        "budget_usd": 1.0,
        "smoke": True,
        "stacks": [],
        "models": {},
        "phase": None,
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    import sastrike.cli as cli_module

    orig_load_config = cli_module.load_config

    def _patched_load_config():
        cfg, models_cfg, settings = orig_load_config()
        cfg.runs_dir = str(runs_dir)
        return cfg, models_cfg, settings

    monkeypatch.setattr(cli_module, "load_config", _patched_load_config)

    result = runner.invoke(app, ["runs", "list"])
    assert result.exit_code == 0
    assert "20260101-000000-abcdef" in result.output
    assert "x" in result.output


def test_consent_reset_no_file(tmp_path: Path, monkeypatch) -> None:
    import sastrike.cli as cli_module

    orig_load_config = cli_module.load_config

    def _patched_load_config():
        cfg, models_cfg, settings = orig_load_config()
        cfg.redaction.consent_file = str(tmp_path / "no-consent.json")
        return cfg, models_cfg, settings

    monkeypatch.setattr(cli_module, "load_config", _patched_load_config)

    result = runner.invoke(app, ["consent", "reset", "--yes"])
    assert result.exit_code == 0
    assert "No consent file found" in result.output


def test_consent_reset_deletes_file_with_yes(tmp_path: Path, monkeypatch) -> None:
    consent_path = tmp_path / "consent.json"
    consent_path.write_text("[]", encoding="utf-8")

    import sastrike.cli as cli_module

    orig_load_config = cli_module.load_config

    def _patched_load_config():
        cfg, models_cfg, settings = orig_load_config()
        cfg.redaction.consent_file = str(consent_path)
        return cfg, models_cfg, settings

    monkeypatch.setattr(cli_module, "load_config", _patched_load_config)

    result = runner.invoke(app, ["consent", "reset", "--yes"])
    assert result.exit_code == 0
    assert not consent_path.exists()


def test_models_list_without_api_key_reports_clear_error(monkeypatch) -> None:
    import sastrike.cli as cli_module

    orig_load_config = cli_module.load_config

    def _patched_load_config():
        cfg, models_cfg, settings = orig_load_config()
        settings.openai_api_key = None
        return cfg, models_cfg, settings

    monkeypatch.setattr(cli_module, "load_config", _patched_load_config)

    result = runner.invoke(app, ["models", "list"])
    assert result.exit_code == 1
    assert "OPENAI_API_KEY" in result.output


def _make_run_with_index(tmp_path: Path) -> tuple[Path, str]:
    """A tmp runs/ dir with one run: index.sqlite (one route/one handler slice) + manifest.json
    pointing target_root at a small on-disk source tree, so `query context-stats` has real files."""
    from sastrike.contracts.codeindex import EdgeKind, FlowEdge, Route, Symbol, SymbolKind
    from sastrike.contracts.finding import Confidence, Location
    from sastrike.contracts.index import Language, Stack
    from sastrike.index.db import CodeIndexDB
    from sastrike.index.ids import edge_id
    from sastrike.index.slices import build_slices

    runs_dir = tmp_path / "runs"
    run_id = "20260101-000000-abcdef"
    run_dir = runs_dir / run_id
    run_dir.mkdir(parents=True)

    src_root = tmp_path / "target"
    (src_root / "app").mkdir(parents=True)
    (src_root / "app" / "UserController.php").write_text(
        "<?php\nclass UserController {\n    public function show() {}\n}\n", encoding="utf-8"
    )
    (src_root / "routes").mkdir()
    (src_root / "routes" / "web.php").write_text("<?php\n// route table\n", encoding="utf-8")

    db = CodeIndexDB(run_dir / "index.sqlite")
    cls = Symbol(
        id="cls1", stack=Stack.PHP_LARAVEL, language=Language.PHP, kind=SymbolKind.CONTROLLER,
        name="UserController", qualified_name="App\\Http\\Controllers\\UserController",
        location=Location(path="app/UserController.php", start_line=2), parser="treesitter",
    )
    method = Symbol(
        id="m1", stack=Stack.PHP_LARAVEL, language=Language.PHP, kind=SymbolKind.METHOD,
        name="show", qualified_name="App\\Http\\Controllers\\UserController::show",
        location=Location(path="app/UserController.php", start_line=3), parent_id="cls1", parser="treesitter",
    )
    db.upsert_symbols([cls, method])
    db.upsert_files([
        ("app/UserController.php", "php", "php-laravel", None, 20),
        ("routes/web.php", "php", "php-laravel", None, 5),
    ])
    route = Route(
        id="rt1", stack=Stack.PHP_LARAVEL, methods=["GET"], path="/user/{id}",
        handler_raw="UserController@show", handler_symbol_id="m1",
        location=Location(path="routes/web.php", start_line=2),
    )
    db.upsert_routes([route])
    db.upsert_edges([FlowEdge(
        id=edge_id(EdgeKind.ROUTE_DISPATCH, "rt1", "m1", "routes/web.php", 2),
        kind=EdgeKind.ROUTE_DISPATCH, from_id="rt1", to_id="m1", engine="test", confidence=Confidence.HIGH,
    )])
    build_slices(db)
    db.close()

    manifest = {
        "run_id": run_id, "target_root": str(src_root), "target_name": "target",
        "created_at": "2026-01-01T00:00:00Z", "status": "completed", "budget_usd": 1.0,
        "smoke": True, "stacks": [], "models": {}, "phase": None,
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return runs_dir, run_id


def test_query_context_stats_prints_duplication(tmp_path: Path, monkeypatch) -> None:
    runs_dir, run_id = _make_run_with_index(tmp_path)

    import sastrike.cli as cli_module

    orig_load_config = cli_module.load_config

    def _patched_load_config():
        cfg, models_cfg, settings = orig_load_config()
        cfg.runs_dir = str(runs_dir)
        return cfg, models_cfg, settings

    monkeypatch.setattr(cli_module, "load_config", _patched_load_config)

    result = runner.invoke(app, ["query", "context-stats", run_id])
    assert result.exit_code == 0, result.output
    assert "duplication" in result.output


def test_query_context_stats_threshold_defaults_to_config_value(tmp_path: Path, monkeypatch) -> None:
    """`--threshold` used to default to the literal 3, independent of config, so a non-default
    `shared_file_threshold` in config/sastrike.yaml would silently disagree with what the real runner
    (sast_runner.run_sast, which reads cfg.shared_file_threshold) used. It must default to None and
    fall back to the config value, and an explicit --threshold must still override it."""
    runs_dir, run_id = _make_run_with_index(tmp_path)

    import sastrike.cli as cli_module
    from sastrike.eval import context_accounting as accounting_module

    orig_load_config = cli_module.load_config
    seen_thresholds: list[int] = []
    orig_context_stats = accounting_module.context_stats

    def _spy_context_stats(db, source_root, *, threshold=3, redesign=True, run_dir=None):
        seen_thresholds.append(threshold)
        return orig_context_stats(db, source_root, threshold=threshold, redesign=redesign, run_dir=run_dir)

    def _patched_load_config():
        cfg, models_cfg, settings = orig_load_config()
        cfg.runs_dir = str(runs_dir)
        cfg.shared_file_threshold = 7
        return cfg, models_cfg, settings

    monkeypatch.setattr(cli_module, "load_config", _patched_load_config)
    monkeypatch.setattr(accounting_module, "context_stats", _spy_context_stats)

    result = runner.invoke(app, ["query", "context-stats", run_id])
    assert result.exit_code == 0, result.output
    # context_stats is called once per "before"/"after" label -> the config's threshold both times.
    assert seen_thresholds == [7, 7]

    result_override = runner.invoke(app, ["query", "context-stats", run_id, "--threshold", "9"])
    assert result_override.exit_code == 0, result_override.output
    assert seen_thresholds[-2:] == [9, 9]


# --------------------------------------------------------------------------------------------------- kb


NO_SHARE_PROJECT = "example-private-app"  # stands in for a project the user marked kb.no_share_suggest


def _patch_kb_dir(monkeypatch, kb_dir: Path) -> None:
    import sastrike.cli as cli_module

    orig_load_config = cli_module.load_config

    def _patched_load_config():
        cfg, models_cfg, settings = orig_load_config()
        cfg.kb_dir = str(kb_dir)
        cfg.kb.no_share_suggest = [NO_SHARE_PROJECT]
        return cfg, models_cfg, settings

    monkeypatch.setattr(cli_module, "load_config", _patched_load_config)


def _seed_kb_dir(tmp_path: Path) -> tuple[Path, str, str, str]:
    """kb/ with two project stores: lab-1a2b3c4d (a noted 'real' verdict fp1, a plain 'not_a_bug'
    verdict fp2) and example-private-app-9f8e7d6c (one noted verdict fp3). fp3's
    project name matches the kb.no_share_suggest entry `_patch_kb_dir` sets."""
    from datetime import UTC, datetime

    from sastrike.kb.store import ProjectKB, Verdict

    kb_dir = tmp_path / "kb"
    (kb_dir / "projects").mkdir(parents=True)

    lab_path = kb_dir / "projects" / "lab-1a2b3c4d.sqlite"
    jo_path = kb_dir / "projects" / f"{NO_SHARE_PROJECT}-9f8e7d6c.sqlite"

    import hashlib

    # Real 64-hex fingerprints (Finding.fingerprint is a sha256 hexdigest), with distinct first chars.
    fp1, fp2, fp3 = (hashlib.sha256(s.encode()).hexdigest() for s in ("noted-0001", "plain-0002", "jo-0003"))

    def _v(fp: str, decision: str, note: str) -> Verdict:
        return Verdict(
            fingerprint=fp, rule_id="R1", category="xss", engine="opengrep", path="app/main.py",
            start_line=10, symbol=None, stack="php-laravel", decision=decision, note=note,
            code_hash="abc123", run_id="run-1", decided_at=datetime(2026, 1, 1, tzinfo=UTC),
        )

    lab_kb = ProjectKB.open(lab_path)
    lab_kb.record(_v(fp1, "real", "safe: escaped"))
    lab_kb.record(_v(fp2, "not_a_bug", ""))
    lab_kb.close()

    jo_kb = ProjectKB.open(jo_path)
    jo_kb.record(_v(fp3, "real", "known false positive pattern"))
    # A second decision on the same rule + category + stack, so fp3 "looks general" (kb/share.py).
    jo_kb.record(_v(hashlib.sha256(b"jo-0004").hexdigest(), "real", ""))
    jo_kb.close()

    return kb_dir, fp1, fp2, fp3


def test_kb_show_summary_and_project(tmp_path: Path, monkeypatch) -> None:
    kb_dir, _fp1, _fp2, _fp3 = _seed_kb_dir(tmp_path)
    _patch_kb_dir(monkeypatch, kb_dir)
    monkeypatch.setenv("COLUMNS", "200")  # full 64-hex fingerprints need a normal-width terminal

    r = runner.invoke(app, ["kb", "show"])
    assert r.exit_code == 0, r.output
    assert "lab" in r.output

    r = runner.invoke(app, ["kb", "show", "--project", "lab"])
    assert r.exit_code == 0, r.output
    assert "not_a_bug" in r.output or "real" in r.output


def test_kb_show_project_note_escapes_rich_markup(tmp_path: Path, monkeypatch) -> None:
    """A note containing bracketed text that looks like rich markup must show up literally in
    `kb show --project` output — brackets preserved, no style applied/eaten."""
    from sastrike.kb.store import ProjectKB

    kb_dir, fp1, _fp2, _fp3 = _seed_kb_dir(tmp_path)
    _patch_kb_dir(monkeypatch, kb_dir)
    monkeypatch.setenv("COLUMNS", "300")  # wide enough that rich doesn't truncate the Note column

    tricky_note = "safe via [htmlspecialchars] and [red]X[/red]"
    kb = ProjectKB.open(kb_dir / "projects" / "lab-1a2b3c4d.sqlite")
    kb.set_note(fp1, tricky_note)
    kb.close()

    r = runner.invoke(app, ["kb", "show", "--project", "lab"])
    assert r.exit_code == 0, r.output
    assert "[htmlspecialchars]" in r.output
    assert "[red]X[/red]" in r.output


def test_kb_show_is_readonly(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb-fresh"
    _patch_kb_dir(monkeypatch, kb_dir)

    r = runner.invoke(app, ["kb", "show"])
    assert r.exit_code == 0, r.output
    assert not kb_dir.exists()


def test_kb_project_prefix_is_exact_not_startswith(tmp_path: Path, monkeypatch) -> None:
    from sastrike.kb.store import ProjectKB

    kb_dir, _fp1, _fp2, _fp3 = _seed_kb_dir(tmp_path)
    ProjectKB.open(kb_dir / "projects" / "lab-laravel-1a2b3c4d.sqlite").close()
    _patch_kb_dir(monkeypatch, kb_dir)

    r = runner.invoke(app, ["kb", "show", "--project", "lab"])
    assert r.exit_code == 0, r.output
    assert "lab-laravel" not in r.output

    # A second file with the same NAME (different root hash) is now ambiguous.
    ProjectKB.open(kb_dir / "projects" / "lab-9e8d7c6b.sqlite").close()
    r = runner.invoke(app, ["kb", "show", "--project", "lab"])
    assert r.exit_code == 1
    assert "full name" in r.output

    # ...and the full store stem picks exactly one of them.
    monkeypatch.setenv("COLUMNS", "200")
    r = runner.invoke(app, ["kb", "show", "--project", "lab-1a2b3c4d"])
    assert r.exit_code == 0, r.output
    assert _fp1 in r.output
    r = runner.invoke(app, ["kb", "show", "--project", "lab-9e8d7c6b"])
    assert r.exit_code == 0, r.output
    assert _fp1 not in r.output


def test_kb_note_and_forget(tmp_path: Path, monkeypatch) -> None:
    kb_dir, _fp1, fp2, _fp3 = _seed_kb_dir(tmp_path)
    _patch_kb_dir(monkeypatch, kb_dir)

    r = runner.invoke(app, ["kb", "note", fp2, "safe: escaped by framework", "--project", "lab"])
    assert r.exit_code == 0, r.output

    r = runner.invoke(app, ["kb", "note", "no-such-fp", "text", "--project", "lab"])
    assert r.exit_code == 1

    r = runner.invoke(app, ["kb", "forget", fp2, "--project", "lab"])
    assert r.exit_code == 0, r.output

    r = runner.invoke(app, ["kb", "forget", fp2, "--project", "lab"])
    assert r.exit_code == 1


def test_kb_share_candidates_skip_private_project_and_share_needs_confirm(tmp_path: Path, monkeypatch) -> None:
    from sastrike.kb.store import GlobalKB

    kb_dir, fp1, _fp2, _fp3 = _seed_kb_dir(tmp_path)
    _patch_kb_dir(monkeypatch, kb_dir)
    monkeypatch.setenv("COLUMNS", "200")  # full 64-hex fingerprints need a normal-width terminal
    global_path = kb_dir / "global.sqlite"

    r = runner.invoke(app, ["kb", "share"])
    assert r.exit_code == 0, r.output
    assert "lab" in r.output and NO_SHARE_PROJECT not in r.output

    r = runner.invoke(app, ["kb", "share", "--project", NO_SHARE_PROJECT])
    assert r.exit_code == 0, r.output
    assert NO_SHARE_PROJECT in r.output

    r = runner.invoke(app, ["kb", "share", fp1, "--project", "lab"], input="n\n")
    assert r.exit_code == 1
    assert GlobalKB.open(global_path).active() == []

    r = runner.invoke(app, ["kb", "share", fp1, "--project", "lab"], input="y\n")
    assert r.exit_code == 0, r.output
    assert len(GlobalKB.open(global_path).active()) == 1


def test_kb_show_and_share_print_full_fingerprints(tmp_path: Path, monkeypatch) -> None:
    """The tool's own output must be usable as input to note/forget/share: full 64-hex fingerprints."""
    kb_dir, fp1, _fp2, _fp3 = _seed_kb_dir(tmp_path)
    _patch_kb_dir(monkeypatch, kb_dir)
    monkeypatch.setenv("COLUMNS", "300")

    r = runner.invoke(app, ["kb", "show", "--project", "lab"])
    assert r.exit_code == 0, r.output
    assert fp1 in r.output

    r = runner.invoke(app, ["kb", "share", "--project", "lab"])
    assert r.exit_code == 0, r.output
    assert fp1 in r.output


def test_kb_fingerprint_unique_prefix_accepted(tmp_path: Path, monkeypatch) -> None:
    from sastrike.kb.store import GlobalKB, ProjectKB

    kb_dir, fp1, fp2, _fp3 = _seed_kb_dir(tmp_path)
    _patch_kb_dir(monkeypatch, kb_dir)

    r = runner.invoke(app, ["kb", "note", fp2[:8], "framework escapes it", "--project", "lab"])
    assert r.exit_code == 0, r.output
    kb = ProjectKB.open(kb_dir / "projects" / "lab-1a2b3c4d.sqlite")
    assert kb.latest(fp2).note == "framework escapes it"
    kb.close()

    r = runner.invoke(app, ["kb", "share", fp1[:12], "--project", "lab"], input="y\n")
    assert r.exit_code == 0, r.output
    assert [lesson.fingerprint for lesson in GlobalKB.open(kb_dir / "global.sqlite").active()] == [fp1]

    r = runner.invoke(app, ["kb", "forget", fp2[:10], "--project", "lab"])
    assert r.exit_code == 0, r.output
    kb = ProjectKB.open(kb_dir / "projects" / "lab-1a2b3c4d.sqlite")
    assert kb.latest(fp2) is None
    assert kb.latest(fp1) is not None
    kb.close()


def test_kb_fingerprint_prefix_too_short_or_ambiguous(tmp_path: Path, monkeypatch) -> None:
    from datetime import UTC, datetime

    from sastrike.kb.store import ProjectKB, Verdict

    kb_dir, fp1, _fp2, _fp3 = _seed_kb_dir(tmp_path)
    _patch_kb_dir(monkeypatch, kb_dir)
    monkeypatch.setenv("COLUMNS", "300")

    r = runner.invoke(app, ["kb", "forget", fp1[:7], "--project", "lab"])
    assert r.exit_code == 1
    assert "at least 8" in r.output

    # A second verdict sharing fp1's first 10 hex chars makes that prefix ambiguous.
    twin = fp1[:10] + ("0" * 54 if fp1[10] != "0" else "1" * 54)
    kb = ProjectKB.open(kb_dir / "projects" / "lab-1a2b3c4d.sqlite")
    kb.record(Verdict(
        fingerprint=twin, rule_id="R1", category="xss", engine="opengrep", path="app/main.py", start_line=12,
        decision="not_a_bug", run_id="run-2", decided_at=datetime(2026, 1, 2, tzinfo=UTC),
    ))
    kb.close()

    r = runner.invoke(app, ["kb", "forget", fp1[:10], "--project", "lab"])
    assert r.exit_code == 1
    assert "ambiguous" in r.output
    assert fp1 in r.output and twin in r.output
    kb = ProjectKB.open(kb_dir / "projects" / "lab-1a2b3c4d.sqlite")
    assert kb.latest(fp1) is not None and kb.latest(twin) is not None  # nothing deleted
    kb.close()

    # The full fingerprint still resolves exactly.
    r = runner.invoke(app, ["kb", "forget", fp1, "--project", "lab"])
    assert r.exit_code == 0, r.output


def test_kb_share_list_uses_spec_heuristic(tmp_path: Path, monkeypatch) -> None:
    """Listed: same rule+category+stack decided more than once AND a note with no app-specific symbol.
    Not listed: a one-off decision, or a note naming the finding's own symbol/file."""
    import hashlib
    from datetime import UTC, datetime

    from sastrike.kb.store import ProjectKB, Verdict

    kb_dir = tmp_path / "kb"
    (kb_dir / "projects").mkdir(parents=True)
    fps = [hashlib.sha256(f"h{i}".encode()).hexdigest() for i in range(4)]

    def _v(fp: str, rule: str, note: str, symbol: str | None = None, path: str = "app/Http/Controllers/UserController.php") -> Verdict:
        return Verdict(
            fingerprint=fp, rule_id=rule, category="xss", engine="opengrep", path=path, start_line=5,
            symbol=symbol, stack="php-laravel", decision="not_a_bug", note=note, run_id="r",
            decided_at=datetime(2026, 1, 1, tzinfo=UTC),
        )

    kb = ProjectKB.open(kb_dir / "projects" / "app-1a2b3c4d.sqlite")
    kb.record(_v(fps[0], "blade.echo", "Blade {{ }} escapes output"))
    kb.record(_v(fps[1], "blade.echo", "only UserController passes trusted html"))  # names the file stem
    kb.record(_v(fps[2], "blade.echo", "safe here", symbol="App\\Views\\renderProfile"))
    kb.record(_v(fps[3], "one.off", "Blade escapes output"))  # rule seen once only
    kb.close()
    _patch_kb_dir(monkeypatch, kb_dir)
    monkeypatch.setenv("COLUMNS", "250")

    r = runner.invoke(app, ["kb", "share"])
    assert r.exit_code == 0, r.output
    assert fps[0] in r.output
    assert fps[2] in r.output  # "safe here" doesn't mention renderProfile
    assert fps[1] not in r.output
    assert fps[3] not in r.output


def test_kb_share_previews_lesson_and_refuses_duplicates(tmp_path: Path, monkeypatch) -> None:
    from sastrike.kb.store import GlobalKB

    kb_dir, fp1, _fp2, _fp3 = _seed_kb_dir(tmp_path)
    _patch_kb_dir(monkeypatch, kb_dir)
    monkeypatch.setenv("COLUMNS", "200")

    r = runner.invoke(app, ["kb", "share", fp1, "--project", "lab"], input="y\n")
    assert r.exit_code == 0, r.output
    preview = r.output.split("Share this lesson")[0]
    for expected in ("decision: real", "category: xss", "stack:    php-laravel", "note:     safe: escaped"):
        assert expected in preview

    r = runner.invoke(app, ["kb", "share", fp1, "--project", "lab"], input="y\n")
    assert r.exit_code == 0, r.output
    assert "already shared" in r.output
    gkb = GlobalKB.open(kb_dir / "global.sqlite")
    assert len(gkb.active()) == 1
    gkb.close()


# ------------------------------------------------------------------------------- kb history / undo


def _seed_change(
    kb_dir: Path, *, source: str = "r1:1", kind: str = "rule", title: str = "a title",
    target: str = "kb/rules/php-laravel/1.yaml", stack: str | None = "php-laravel",
    status: str = "active", reason: str = "", when=None,
) -> int:
    from datetime import UTC, datetime

    from sastrike.kb.changes import Change, ChangeStore

    now = when or datetime.now(UTC)
    store = ChangeStore.open(kb_dir / "global.sqlite")
    try:
        return store.add(Change(
            kind=kind, source=source, title=title, content="content", target=target, stack=stack,
            status=status, reason=reason, created_at=now, updated_at=now,
        ))
    finally:
        store.close()


def test_kb_history_lists_newest_first_and_filters_by_status(tmp_path: Path, monkeypatch) -> None:
    from datetime import UTC, datetime, timedelta

    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    t = datetime.now(UTC)
    _seed_change(kb_dir, source="r1:1", title="first", status="active", when=t)
    _seed_change(kb_dir, source="r1:2", title="second", status="undone", when=t + timedelta(seconds=1))

    r = runner.invoke(app, ["kb", "history"])
    assert r.exit_code == 0, r.output
    assert r.output.index("second") < r.output.index("first")  # newest first

    r = runner.invoke(app, ["kb", "history", "--status", "undone"])
    assert r.exit_code == 0, r.output
    assert "second" in r.output and "first" not in r.output


def test_kb_history_escapes_markup_and_control_bytes(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    monkeypatch.setenv("COLUMNS", "300")
    _seed_change(kb_dir, title=f"title{_HOSTILE}[red]x[/red]")

    r = runner.invoke(app, ["kb", "history"])
    assert r.exit_code == 0, r.output
    _assert_no_raw_control_bytes(r.output)
    assert "[red]x[/red]" in r.output


def test_kb_undo_rule_removes_file_and_marks_undone(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    rule_path = kb_dir / "rules" / "php-laravel" / "1.yaml"
    rule_path.parent.mkdir(parents=True)
    rule_path.write_text("rules: []\n")
    cid = _seed_change(kb_dir, kind="rule", target=str(rule_path))

    r = runner.invoke(app, ["kb", "undo", str(cid)])
    assert r.exit_code == 0, r.output
    assert not rule_path.exists()

    r = runner.invoke(app, ["kb", "history"])
    assert "undone" in r.output


def test_kb_undo_unknown_id_exits_1(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)

    r = runner.invoke(app, ["kb", "undo", "999999"])
    assert r.exit_code == 1
    assert "999999" in r.output


def test_kb_history_unknown_status_exits_1(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)

    r = runner.invoke(app, ["kb", "history", "--status", "bogus"])
    assert r.exit_code == 1
    assert "bogus" in r.output


def test_kb_undo_already_undone_exits_1_and_changes_nothing(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    cid = _seed_change(kb_dir, kind="prompt", target="sast.md", status="undone", reason="already gone")

    r = runner.invoke(app, ["kb", "undo", str(cid)])
    assert r.exit_code == 1
    assert "already undone" in r.output

    from sastrike.kb.changes import ChangeStore

    store = ChangeStore.open(kb_dir / "global.sqlite")
    got = store.get(cid)
    store.close()
    assert got.status == "undone" and got.reason == "already gone"  # untouched


def test_kb_undo_failed_test_exits_1(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    cid = _seed_change(kb_dir, kind="rule", status="failed_test", reason="hit a decoy")

    r = runner.invoke(app, ["kb", "undo", str(cid)])
    assert r.exit_code == 1
    assert "never active" in r.output


# --------------------------------------------------------------------------------- research topics


def test_research_topics_add_list_remove(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)

    r = runner.invoke(app, ["research", "topics-add", "laravel/framework", "--ecosystem", "Packagist",
                             "--version", "13.17"])
    assert r.exit_code == 0, r.output

    r = runner.invoke(app, ["research", "topics"])
    assert r.exit_code == 0, r.output
    assert "laravel/framework" in r.output
    assert "Packagist" in r.output
    assert "13.17" in r.output

    r = runner.invoke(app, ["research", "topics-remove", "laravel/framework"])
    assert r.exit_code == 0, r.output

    r = runner.invoke(app, ["research", "topics"])
    assert r.exit_code == 0, r.output
    assert "laravel/framework" not in r.output


def test_research_topics_escapes_rich_markup(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)

    r = runner.invoke(app, ["research", "topics-add", "[red]x[/red]"])
    assert r.exit_code == 0, r.output

    r = runner.invoke(app, ["research", "topics"])
    assert r.exit_code == 0, r.output
    assert "[red]x[/red]" in r.output


# ------------------------------------------------------------------------------- research review/suggestions


def _seed_suggestion(
    kb_dir: Path, suggestion_id: str, *, status: str = "new", content: str = "rules:\n  - id: x",
    title: str | None = None, reason: str = "because", sources: list[str] | None = None,
    stack: str | None = None, category: str | None = None, kind: str = "rule",
) -> None:
    from sastrike.research.schemas import Suggestion
    from sastrike.research.store import ResearchStore, content_hash

    store = ResearchStore.open(kb_dir / "global.sqlite")
    try:
        h = content_hash(kind, content)
        store.save_suggestions("r1", [Suggestion(
            id=suggestion_id, kind=kind, title=title or f"title-{suggestion_id}", content=content,
            reason=reason, sources=sources if sources is not None else ["https://osv.dev/x"],
            stack=stack, category=category, content_hash=h, validated=True if kind == "rule" else None,
            status="new",
        )])
        if status != "new":
            store.set_status(suggestion_id, status)
    finally:
        store.close()


def test_research_suggestions_table_and_status_filter(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    _seed_suggestion(kb_dir, "r1:1", status="new")
    _seed_suggestion(kb_dir, "r1:2", status="approved")

    r = runner.invoke(app, ["research", "suggestions"])
    assert r.exit_code == 0, r.output
    assert "r1:1" in r.output and "r1:2" in r.output

    r = runner.invoke(app, ["research", "suggestions", "--status", "approved"])
    assert r.exit_code == 0, r.output
    assert "r1:2" in r.output and "r1:1" not in r.output


def test_research_review_approve_reject_quit(tmp_path: Path, monkeypatch) -> None:
    from sastrike.research.store import ResearchStore

    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    _seed_suggestion(kb_dir, "r1:1")
    _seed_suggestion(kb_dir, "r1:2")
    _seed_suggestion(kb_dir, "r1:3")

    r = runner.invoke(app, ["research", "review"], input="approve\nreject\nquit\nn\n")
    assert r.exit_code == 0, r.output
    assert "Approved 1, rejected 1, skipped 0." in r.output
    assert "Adopt all 1 approved suggestion(s) not yet adopted?" in r.output

    store = ResearchStore.open(kb_dir / "global.sqlite")
    try:
        by_id = {s.id: s.status for s in store.suggestions()}
    finally:
        store.close()
    # Newest first (r1:3, r1:2, r1:1): approve, reject, quit.
    assert by_id == {"r1:3": "approved", "r1:2": "rejected", "r1:1": "new"}


def test_research_review_adopts_when_confirmed(tmp_path: Path, monkeypatch) -> None:
    """The end-of-review "adopt now?" prompt, answered yes: `adopt_approved` runs and
    its results are printed via the same helper `sastrike kb adopt` uses. A `prompt`-kind suggestion is
    used so this is deterministic without Opengrep/a fake gate runner."""
    from sastrike.kb.changes import ChangeStore

    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    _seed_suggestion(
        kb_dir, "r1:1", kind="prompt", content="Always double-check output encoding.", title="encoding reminder",
    )

    r = runner.invoke(app, ["research", "review"], input="approve\ny\n")
    assert r.exit_code == 0, r.output
    assert "Approved 1, rejected 0, skipped 0." in r.output
    assert "Adopt all 1 approved suggestion(s) not yet adopted?" in r.output
    assert "prompt" in r.output and "encoding reminder" in r.output and "active" in r.output

    store = ChangeStore.open(kb_dir / "global.sqlite")
    try:
        changes = store.list()
    finally:
        store.close()
    assert len(changes) == 1
    assert changes[0].kind == "prompt" and changes[0].status == "active" and changes[0].target == "sast.md"


def test_research_review_escapes_rich_markup(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    _seed_suggestion(kb_dir, "r1:1", content="[red]x[/red]")

    r = runner.invoke(app, ["research", "review"], input="quit\n")
    assert r.exit_code == 0, r.output
    assert "[red]x[/red]" in r.output


# ------------------------------------------------------ research: control bytes in untrusted text

_ESC_SEQ = "\x1b[2J"  # CSI: clear screen
_OSC_SEQ = "\x1b]0;pwned\x07"  # OSC: set window title, BEL-terminated
_C1_CSI = "\x9b31m"  # 8-bit CSI form (C1 control byte 0x9b)
_HOSTILE = _ESC_SEQ + _OSC_SEQ + _C1_CSI


def _assert_no_raw_control_bytes(output: str) -> None:
    for byte in ("\x1b", "\x07", "\x9b"):
        assert byte not in output


def test_research_review_strips_control_bytes_from_title_content_sources(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    _seed_suggestion(
        kb_dir, "r1:1",
        title=f"title{_HOSTILE}",
        content=f"line1\n{_HOSTILE}HACKED\nline3",
        sources=[f"https://osv.dev/x{_HOSTILE}"],
    )

    r = runner.invoke(app, ["research", "review"], input="quit\n")
    assert r.exit_code == 0, r.output
    _assert_no_raw_control_bytes(r.output)
    # Multi-line rule content still shows its real line breaks.
    assert "line1" in r.output and "line3" in r.output
    lines = r.output.splitlines()
    assert any(line.strip() == "line1" for line in lines)
    assert any(line.strip() == "line3" for line in lines)


def test_research_suggestions_strips_control_bytes_from_title(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    _seed_suggestion(
        kb_dir, "r1:1", title=f"title{_HOSTILE}", stack=f"stack{_HOSTILE}", category=f"cat{_HOSTILE}",
    )

    r = runner.invoke(app, ["research", "suggestions"])
    assert r.exit_code == 0, r.output
    _assert_no_raw_control_bytes(r.output)


def test_research_topics_strips_control_bytes_from_name(tmp_path: Path, monkeypatch) -> None:
    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    hostile_name = f"evil-pkg{_HOSTILE}"

    r = runner.invoke(app, ["research", "topics-add", hostile_name])
    assert r.exit_code == 0, r.output
    _assert_no_raw_control_bytes(r.output)

    r = runner.invoke(app, ["research", "topics"])
    assert r.exit_code == 0, r.output
    _assert_no_raw_control_bytes(r.output)


def test_kb_history_date_shows_activated_at_when_present(tmp_path: Path, monkeypatch) -> None:
    """A rule inserted as a placeholder long before it actually went live shows its ACTIVATION date."""
    from datetime import UTC, datetime

    from sastrike.kb.changes import Change, ChangeStore

    kb_dir = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_dir)
    monkeypatch.setenv("COLUMNS", "300")
    created = datetime(2021, 3, 4, tzinfo=UTC)
    store = ChangeStore.open(kb_dir / "global.sqlite")
    try:
        store.add(Change(
            kind="rule", source="r9:1", title="late rule", content="c", target="t", status="active",
            reason="ok", created_at=created, updated_at=created, activated_at=datetime(2022, 5, 6, tzinfo=UTC),
        ))
        store.add(Change(
            kind="prompt", source="r9:2", title="never stamped", content="c", target="sast.md",
            status="active", reason="ok", created_at=datetime(2023, 7, 8, tzinfo=UTC),
            updated_at=datetime(2023, 7, 8, tzinfo=UTC),
        ))
    finally:
        store.close()

    r = runner.invoke(app, ["kb", "history"])
    assert r.exit_code == 0, r.output
    assert "2022-05-06" in r.output and "2021-03-04" not in r.output
    assert "2023-07-08" in r.output  # falls back to created_at


def test_kb_history_uses_the_registry_status_list() -> None:
    import sastrike.cli as cli_mod
    from sastrike.kb.changes import CHANGE_STATUSES

    assert not hasattr(cli_mod, "_CHANGE_STATUSES")
    assert cli_mod.CHANGE_STATUSES is CHANGE_STATUSES
