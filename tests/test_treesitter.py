from __future__ import annotations

import asyncio
from pathlib import Path

from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, Stack
from sastrike.engine.base import EngineContext
from sastrike.engine.treesitter.adapter import TreeSitterAdapter

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"


def _entry(path: str, language: Language, stack: Stack | None) -> AnalysisSetEntry:
    return AnalysisSetEntry(path=path, size_bytes=1, language=language, stack=stack, included=True, est_tokens=10)


def _ctx(tmp_path: Path, entries: list[AnalysisSetEntry]) -> EngineContext:
    aset = AnalysisSet(
        target_root=str(FIXTURE_ROOT), stacks=[], entries=entries, included_files=len(entries), included_bytes=1,
        included_tokens=1, excluded_files=0, excluded_by_reason={}, rules_source="test",
    )
    return EngineContext(
        run_id="r1", target_root=FIXTURE_ROOT, run_dir=tmp_path, out_dir=tmp_path / "engines" / "treesitter",
        cache_dir=tmp_path / "cache", aset=aset, files=entries, stacks=[],
    )


def test_available() -> None:
    ok, version = TreeSitterAdapter().available()
    assert ok is True
    assert version


def test_php_controller_symbols_and_taint(tmp_path: Path) -> None:
    entries = [_entry("app/Http/Controllers/UserController.php", Language.PHP, Stack.PHP_LARAVEL)]
    result = asyncio.run(TreeSitterAdapter().run(_ctx(tmp_path, entries)))

    classes = [s for s in result.symbols if s.name == "UserController"]
    assert len(classes) == 1
    methods = {s.name: s for s in result.symbols if s.qualified_name.endswith("UserController::show")
               or s.qualified_name.endswith("UserController::profile")}
    assert "show" in [s.name for s in result.symbols]
    assert "profile" in [s.name for s in result.symbols]

    show_symbol = next(s for s in result.symbols if s.name == "show")
    sinks = [t for t in result.taint_nodes if t.role == "sink" and t.sub_kind == "sql"]
    sources = [t for t in result.taint_nodes if t.role == "source" and t.sub_kind == "request_input"]
    assert sinks, "expected a DB::select sql sink"
    assert sources, "expected a $request->input source"

    # a source and a sink share the enclosing `show` method
    assert any(t.symbol_id == show_symbol.id for t in sinks)
    assert any(t.symbol_id == show_symbol.id for t in sources)

    # DB::select is captured verbatim in the snippet/attrs
    assert any("DB::select" in t.attrs.get("callee", "") for t in sinks)

    # renders_view reference captured for profile()
    view_refs = [r for r in result.references if r.kind.value == "renders_view"]
    assert any(r.target_name == "profile" for r in view_refs)
    del methods  # silence unused-var lint in some configurations; kept for readability above


def test_jsx_dangerously_set_inner_html(tmp_path: Path) -> None:
    entries = [_entry("frontend/src/App.jsx", Language.JSX, Stack.JS_REACT)]
    result = asyncio.run(TreeSitterAdapter().run(_ctx(tmp_path, entries)))
    raw_html_sinks = [t for t in result.taint_nodes if t.sub_kind == "raw_html"]
    assert raw_html_sinks
    assert any("dangerouslySetInnerHTML" in t.snippet for t in raw_html_sinks)
    component = [s for s in result.symbols if s.name == "App"]
    assert component


def test_python_subprocess_shell_sink(tmp_path: Path) -> None:
    entries = [_entry("scripts/tool.py", Language.PYTHON, Stack.PYTHON_GENERIC)]
    result = asyncio.run(TreeSitterAdapter().run(_ctx(tmp_path, entries)))
    shell_sinks = [t for t in result.taint_nodes if t.sub_kind == "shell"]
    assert shell_sinks
    assert any("subprocess.run" in t.snippet for t in shell_sinks)
    funcs = [s for s in result.symbols if s.name == "run"]
    assert funcs


def test_routes_file_static_access_and_imports(tmp_path: Path) -> None:
    entries = [_entry("routes/web.php", Language.PHP, Stack.PHP_LARAVEL)]
    result = asyncio.run(TreeSitterAdapter().run(_ctx(tmp_path, entries)))
    imports = [r for r in result.references if r.kind.value == "import"]
    assert any(r.target_name == "App\\Http\\Controllers\\UserController" for r in imports)
    static_calls = [r for r in result.references if r.kind.value == "static_access"]
    assert any(r.target_name == "Route::get" for r in static_calls)


def test_engine_run_recorded(tmp_path: Path) -> None:
    entries = [_entry("scripts/tool.py", Language.PYTHON, Stack.PYTHON_GENERIC)]
    result = asyncio.run(TreeSitterAdapter().run(_ctx(tmp_path, entries)))
    assert result.run.engine == "treesitter"
    assert result.run.error is None
    assert result.run.files_in_scope == 1


def test_unparseable_file_yields_parse_failed_coverage(tmp_path: Path) -> None:
    bad = tmp_path / "bad.php"
    bad.write_bytes(b"<?php \x00\x01\x02 class {{{ ]][[ )( <?= @@@@ \x00\x00\x00 !!! ???")
    entries = [AnalysisSetEntry(path="bad.php", size_bytes=1, language=Language.PHP, stack=Stack.PHP_LARAVEL,
                                 included=True, est_tokens=1)]
    aset = AnalysisSet(target_root=str(tmp_path), stacks=[], entries=entries, included_files=1, included_bytes=1,
                        included_tokens=1, excluded_files=0, excluded_by_reason={}, rules_source="test")
    ctx = EngineContext(run_id="r", target_root=tmp_path, run_dir=tmp_path, out_dir=tmp_path / "engines" / "treesitter",
                         cache_dir=tmp_path / "cache", aset=aset, files=entries, stacks=[])
    result = asyncio.run(TreeSitterAdapter().run(ctx))
    assert any(c.status.value == "parse-failed" for c in result.coverage)


def test_missing_file_does_not_raise(tmp_path: Path) -> None:
    entries = [_entry("does/not/exist.php", Language.PHP, Stack.PHP_LARAVEL)]
    result = asyncio.run(TreeSitterAdapter().run(_ctx(tmp_path, entries)))
    assert any(c.status.value == "parse-failed" for c in result.coverage)
    assert result.run.error is None  # adapter itself never raises; per-file failure is recorded in coverage
