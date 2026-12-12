from __future__ import annotations

import json
from pathlib import Path

import pytest

from sastrike.agents.context import SliceContext, SliceFile
from sastrike.config import load_config
from sastrike.eval.model_compare import (
    build_model_config,
    file_scope_from_contexts,
    get_slice_ids,
)
from sastrike.eval.report_compare import (
    build_matrix,
    build_report,
    classify_findings,
    in_scope_entries,
)
from sastrike.eval.score import Entry


def _entry(
    id_: str,
    *,
    is_vulnerable: bool = True,
    category: str = "sqli",
    file: str = "app/Http/Controllers/FooController.php",
    lines: tuple[int, int] = (10, 12),
    also_accept: list[tuple[str, tuple[int, int]]] | None = None,
    title: str = "",
) -> Entry:
    return Entry(
        id=id_, is_vulnerable=is_vulnerable, category=category, file=file, lines=lines,
        also_accept=also_accept or [], title=title,
    )


def _finding(
    *, category: str = "sqli", path: str = "app/Http/Controllers/FooController.php",
    start_line: int = 11, end_line: int | None = None, title: str = "finding", status: str = "validated",
    severity: str = "high",
) -> dict:
    return {
        "category": category,
        "location": {"path": path, "start_line": start_line, "end_line": end_line},
        "title": title,
        "status": status,
        "severity": severity,
    }


# ---------------------------------------------------------------- in_scope_entries


def test_in_scope_entries_filters_by_primary_file():
    entries = [
        _entry("LAB-001", file="app/Http/Controllers/InScope.php"),
        _entry("LAB-002", file="app/Http/Controllers/OutOfScope.php"),
    ]
    scope = {"app/Http/Controllers/InScope.php"}
    result = in_scope_entries(entries, scope)
    assert [e.id for e in result] == ["LAB-001"]


def test_in_scope_entries_also_accept_counts_as_in_scope():
    entries = [
        _entry(
            "LAB-007", file="app/Http/Controllers/GradeController.php",
            also_accept=[("routes/web.php", (60, 75))],
        ),
    ]
    # Only the also_accept file is in scope, not the primary file — entry still counts as in scope.
    scope = {"routes/web.php"}
    result = in_scope_entries(entries, scope)
    assert [e.id for e in result] == ["LAB-007"]


def test_in_scope_entries_excludes_when_neither_file_in_scope():
    entries = [_entry("LAB-999", file="not/reachable.php")]
    result = in_scope_entries(entries, {"app/Http/Controllers/Other.php"})
    assert result == []


# ---------------------------------------------------------------- classify_findings


def test_classify_findings_true_positive_decoy_unmatched():
    entries = [
        _entry("LAB-001", is_vulnerable=True, category="sqli", file="a.php", lines=(10, 12)),
        _entry("LAB-027", is_vulnerable=False, category="sqli", file="b.php", lines=(20, 22)),
    ]
    findings = [
        _finding(category="sqli", path="a.php", start_line=11, title="real sqli"),  # -> TP
        _finding(category="sqli", path="b.php", start_line=21, title="decoy hit"),  # -> decoy
        _finding(category="xss", path="c.php", start_line=5, title="unrelated"),  # -> unmatched
    ]
    tp, decoy, unmatched, found_ids = classify_findings(findings, entries)
    assert [f["title"] for f in tp] == ["real sqli"]
    assert [f["title"] for f in decoy] == ["decoy hit"]
    assert [f["title"] for f in unmatched] == ["unrelated"]
    assert found_ids == {"LAB-001"}


def test_classify_findings_wrong_category_is_unmatched_even_at_same_location():
    entries = [_entry("LAB-001", is_vulnerable=True, category="sqli", file="a.php", lines=(10, 12))]
    findings = [_finding(category="xss", path="a.php", start_line=11, title="wrong family")]
    tp, decoy, unmatched, found_ids = classify_findings(findings, entries)
    assert tp == []
    assert decoy == []
    assert len(unmatched) == 1
    assert found_ids == set()


# ---------------------------------------------------------------- build_matrix


def test_build_matrix_marks_found_and_missed_per_model():
    entries = [
        _entry("LAB-001", is_vulnerable=True, category="sqli", title="SQLi #1"),
        _entry("LAB-002", is_vulnerable=True, category="idor", title="IDOR #1"),
        _entry("LAB-027", is_vulnerable=False, category="sqli", title="decoy, excluded from matrix"),
    ]
    found_ids_by_model = {
        "gpt-5.5": {"LAB-001", "LAB-002"},
        "gpt-5.4": {"LAB-001"},
        "gpt-5.1": set(),
    }
    matrix = build_matrix(entries, found_ids_by_model)
    by_id = {row["id"]: row for row in matrix}

    assert set(by_id) == {"LAB-001", "LAB-002"}  # decoy never appears in the matrix
    assert by_id["LAB-001"]["gpt-5.5"] is True
    assert by_id["LAB-001"]["gpt-5.4"] is True
    assert by_id["LAB-001"]["gpt-5.1"] is False
    assert by_id["LAB-002"]["gpt-5.5"] is True
    assert by_id["LAB-002"]["gpt-5.4"] is False
    assert by_id["LAB-002"]["gpt-5.1"] is False


# ---------------------------------------------------------------- build_report (end to end, no I/O beyond a tmp GT file)


def _write_gt(tmp_path: Path) -> Path:
    gt_text = """
version: 1
target: test
generated_for: test
entries:
  - id: LAB-001
    is_vulnerable: true
    category: sqli
    file: a.php
    lines: [10, 12]
    title: "SQLi in FooController"
  - id: LAB-002
    is_vulnerable: true
    category: idor
    file: b.php
    lines: [20, 22]
    title: "IDOR in BarController"
  - id: LAB-027
    is_vulnerable: false
    category: sqli
    file: c.php
    lines: [30, 32]
    title: "decoy"
"""
    path = tmp_path / "GROUND-TRUTH.yaml"
    path.write_text(gt_text, encoding="utf-8")
    return path


def test_build_report_scores_baseline_vs_cheaper_model(tmp_path: Path):
    gt_path = _write_gt(tmp_path)
    file_scope = {"a.php", "b.php", "c.php"}
    model_findings = {
        "gpt-5.5": [
            _finding(category="sqli", path="a.php", start_line=11, title="sqli found"),
            _finding(category="idor", path="b.php", start_line=21, title="idor found"),
        ],
        "gpt-5.1": [
            _finding(category="sqli", path="a.php", start_line=11, title="sqli found"),
            # gpt-5.1 misses the IDOR
        ],
    }
    report = build_report(
        run_id="test-run", gt_path=gt_path, file_scope=file_scope,
        model_order=["gpt-5.5", "gpt-5.1"], model_findings=model_findings,
    )
    assert "LAB-001" in report
    assert "LAB-002" in report
    assert "LAB-027" not in report  # decoy never in the per-bug matrix
    assert "gpt-5.5" in report and "gpt-5.1" in report
    # gpt-5.1 must show as missing LAB-002 in its unmatched/matrix section
    assert "idor found" not in report.split("## Unmatched findings")[1].split("### gpt-5.5")[0]


# ---------------------------------------------------------------- get_slice_ids


def test_get_slice_ids_filters_sweep_and_non_ai_sast_units(tmp_path: Path):
    checkpoint = {
        "run_id": "fake",
        "completed_units": [
            "analysis-set:main",
            "redaction:foo.php",
            "ai-sast:abc123",
            "ai-sast:def456",
            "ai-sast:sweep:0",
            "audit:0",
        ],
    }
    (tmp_path / "checkpoint.json").write_text(json.dumps(checkpoint), encoding="utf-8")
    assert get_slice_ids(tmp_path) == ["abc123", "def456"]


def test_get_slice_ids_skips_shared_sweep_units(tmp_path: Path):
    """A current-format checkpoint carries `ai-sast:shared-sweep:<n>` units alongside
    real slice ids. Before the fix, only the `sweep:` prefix was skipped, so `shared-sweep:0` fell
    through as a fake "slice id" and `build_contexts` -> `db.slice()` raised KeyError on it."""
    checkpoint = {
        "run_id": "fake",
        "completed_units": [
            "ai-sast:abc",
            "ai-sast:shared-sweep:0",
            "ai-sast:sweep:0",
        ],
    }
    (tmp_path / "checkpoint.json").write_text(json.dumps(checkpoint), encoding="utf-8")
    assert get_slice_ids(tmp_path) == ["abc"]


# ---------------------------------------------------------------- file_scope_from_contexts


def test_file_scope_from_contexts_unions_ctx_files():
    ctx1 = SliceContext(
        slice_id="s1", name="slice 1", stack="php-laravel",
        files=[SliceFile(path="a.php", tokens=10, text_numbered="1| <?php")],
    )
    ctx2 = SliceContext(
        slice_id="s2", name="slice 2", stack="php-laravel",
        files=[
            SliceFile(path="b.php", tokens=10, text_numbered="1| <?php"),
            SliceFile(path="a.php", tokens=10, text_numbered="1| <?php"),
        ],
        excluded_files=["secret.env"],
    )
    scope = file_scope_from_contexts([ctx1, ctx2])
    assert scope == {"a.php", "b.php"}
    assert "secret.env" not in scope  # excluded files were never shown to the model


def test_file_scope_from_contexts_excludes_extract_only_shared_files():
    """A module-specific extract of a shared file only shows SOME of its lines; `in_scope_entries` has
    no line-range awareness, so counting the whole file as in scope would unfairly score a ground-truth
    entry on a line the extract never included as a guaranteed miss."""
    ctx = SliceContext(
        slice_id="s1", name="slice 1", stack="php-laravel",
        files=[
            SliceFile(path="whole.php", tokens=10, text_numbered="1| <?php"),
            SliceFile(path="shared.php", tokens=5, text_numbered="EXTRACT  file: shared.php", extract=True),
        ],
    )
    scope = file_scope_from_contexts([ctx])
    assert scope == {"whole.php"}
    assert "shared.php" not in scope


# ---------------------------------------------------------------- build_contexts


@pytest.mark.asyncio
async def test_build_contexts_gsc_and_shared_matches_production_for_subset_selection(tmp_path: Path) -> None:
    """The bug this guards against: computing `shared`/GlobalSecurityContext from only the REQUESTED
    slice_ids subset instead of every slice in the index. Here `routes/web.php` only clears the default
    `shared_file_threshold` (>3) when counted across ALL 4 slices — a naive per-subset computation over
    just the one requested slice would see it in only 1 slice and never treat it as shared at all, so
    its GlobalSecurityContext would come back empty. `build_contexts` must match the full-index (i.e.
    production) GlobalSecurityContext even when only one slice id is requested."""
    import shutil

    from sastrike.agents.global_context import build_global_security_context
    from sastrike.config import load_config as _load_config
    from sastrike.contracts.codeindex import FeatureSlice, Route
    from sastrike.engine.treesitter.adapter import TreeSitterAdapter
    from sastrike.eval.model_compare import build_contexts
    from sastrike.index import coverage as coverage_mod
    from sastrike.index import flows as flows_mod
    from sastrike.index import slices as slices_mod
    from sastrike.index.builder import build_index
    from sastrike.index.db import CodeIndexDB
    from sastrike.orchestrator.bus import EventBus
    from sastrike.target.analysis_set import build_analysis_set
    from sastrike.target.loader import Target
    from sastrike.target.stack_detect import detect_stacks

    fixture_root = Path(__file__).parent / "fixtures" / "sample-polyglot"
    cfg, _, _ = _load_config()
    stacks = detect_stacks(fixture_root)
    target = Target(root=fixture_root, name="sample-polyglot")
    aset = build_analysis_set(target, cfg.analysis_set, stacks)

    index_run_dir = tmp_path / "index-run"
    index_run_dir.mkdir(parents=True, exist_ok=True)

    class _IndexCfg:
        def runs_path(self) -> Path:
            return tmp_path / "runs"

    class _IndexTarget:
        root = fixture_root
        name = "sample-polyglot"

    class _NoopCheckpoint:
        def is_done(self, unit: str) -> bool:
            return False

        def mark_done(self, unit: str) -> None:
            pass

    class _IndexRun:
        run_id = "index-build"
        bus = EventBus("index-build", index_run_dir)
        checkpoint = _NoopCheckpoint()
        cfg = _IndexCfg()
        target = _IndexTarget()

    index_run = _IndexRun()
    index_run.run_dir = index_run_dir
    engines_cfg = {"engines": {"treesitter": {"enabled": True}}, "slices": {"max_tokens": 60_000, "max_depth": 6}}
    await build_index(run=index_run, aset=aset, adapters=[TreeSitterAdapter()], engines_cfg=engines_cfg)
    db = CodeIndexDB(index_run_dir / "index.sqlite")

    controller = next(s for s in db.symbols(kind="class") if s.name == "UserController")
    show = next(s for s in db.symbols(kind="method") if s.parent_id == controller.id and s.name == "show")
    route = Route(
        id="rt-hand-1", stack=controller.stack, methods=["GET"], path="/user/{id}",
        handler_raw="UserController@show", handler_symbol_id=show.id, middleware=["auth"], auth_required=True,
        location=show.location.model_copy(update={"path": "routes/web.php", "start_line": 6}),
    )
    db.upsert_routes([route])
    flows_mod.build_structural_edges(db)
    flows_mod.join_intraprocedural(db)
    slices_mod.build_slices(db, max_tokens=60_000, max_depth=6)
    coverage_mod.compute(db, aset)

    real_slice = db.slices()[0]
    extra_slices = [
        FeatureSlice(
            id=f"synthetic-{i}", name=f"synthetic slice {i}", stack=real_slice.stack,
            root_ids=[], module_route_ids=[], symbol_ids=[], file_paths=["routes/web.php"],
            taint_node_ids=[], flow_ids=[], est_tokens=0, depth=0, truncated=False,
        )
        for i in range(3)
    ]
    db.upsert_slices(extra_slices)
    db.close()

    run_dir = tmp_path / "run"
    redacted_root = run_dir / "redacted"
    for entry in aset.entries:
        if not entry.included:
            continue
        src = fixture_root / entry.path
        if not src.is_file():
            continue
        dst = redacted_root / entry.path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(src.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    shutil.copy(index_run_dir / "index.sqlite", run_dir / "index.sqlite")

    db = CodeIndexDB(run_dir / "index.sqlite")
    try:
        all_slices = db.slices()
        assert len(all_slices) == 4  # real + 3 synthetic, all sharing routes/web.php
        threshold = 3

        contexts, gsc, _shared_sweep = build_contexts(
            run_dir, db, [real_slice.id], shared_file_threshold=threshold,
        )
        assert [c.slice_id for c in contexts] == [real_slice.id]

        expected_gsc = build_global_security_context(db, all_slices, redacted_root, threshold)
        assert gsc == expected_gsc
        assert gsc.text  # sanity: routes/web.php really did clear the threshold and produce content

        # Proves this is actually exercising the bug: a GSC built from ONLY the requested subset (the
        # old, buggy behavior) would NOT clear shared_file_threshold=3 with just 1 slice, and so would
        # come back empty — different from the full-index (production) GSC asserted above.
        naive_slices = [s for s in all_slices if s.id == real_slice.id]
        naive_gsc = build_global_security_context(db, naive_slices, redacted_root, threshold)
        assert naive_gsc.text == ""
        assert naive_gsc != expected_gsc
    finally:
        db.close()


# ---------------------------------------------------------------- build_model_config


def test_build_model_config_overrides_sast_model_without_mutating_base():
    _cfg, base_models_cfg, _settings = load_config()
    original_sast_model = base_models_cfg.agents["sast"].model

    overridden = build_model_config(base_models_cfg, "gpt-5.1")

    assert overridden.agents["sast"].model == "gpt-5.1"
    assert base_models_cfg.agents["sast"].model == original_sast_model  # base untouched
    # every other agent entry carried over unchanged
    for name in base_models_cfg.agents:
        if name == "sast":
            continue
        assert overridden.agents[name].model == base_models_cfg.agents[name].model
    # prices/estimator carried over too
    assert overridden.prices == base_models_cfg.prices
    assert overridden.estimator == base_models_cfg.estimator
    # it's a real (deep) copy, not the same object
    assert overridden is not base_models_cfg
    assert overridden.agents["sast"] is not base_models_cfg.agents["sast"]


def test_build_model_config_is_pure_across_repeated_calls():
    _cfg, base_models_cfg, _settings = load_config()
    original_sast_model = base_models_cfg.agents["sast"].model
    a = build_model_config(base_models_cfg, "gpt-5.4")
    b = build_model_config(base_models_cfg, "gpt-5.1")
    assert a.agents["sast"].model == "gpt-5.4"
    assert b.agents["sast"].model == "gpt-5.1"
    # neither call mutated the shared base, and the two overrides don't leak into each other
    assert base_models_cfg.agents["sast"].model == original_sast_model
