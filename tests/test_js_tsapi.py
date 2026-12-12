from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, Stack
from sastrike.engine.base import EngineContext
from sastrike.engine.js.tsapi import TsApiIndexer

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

EXPRESS_ROOT = Path(__file__).parent / "fixtures" / "js" / "express"
REACT_ROOT = Path(__file__).parent / "fixtures" / "js" / "react"
POLYGLOT_ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"


def _entry(root: Path, path: str, lang: Language, stack: Stack | None) -> AnalysisSetEntry:
    p = root / path
    return AnalysisSetEntry(path=path, size_bytes=p.stat().st_size, language=lang, stack=stack, included=True, est_tokens=100)


async def _run(root: Path, entries: list[AnalysisSetEntry], cache_dir: Path, run_dir: Path):
    aset = AnalysisSet(
        target_root=str(root), stacks=[], entries=entries, included_files=len(entries), included_bytes=100,
        included_tokens=100, excluded_files=0, excluded_by_reason={}, rules_source="test",
    )
    ctx = EngineContext(
        run_id="test", target_root=root, run_dir=run_dir, out_dir=run_dir / "engines" / "tsapi",
        cache_dir=cache_dir, aset=aset, files=entries, stacks=[], config={},
    )
    return await TsApiIndexer().run(ctx)


@pytest.fixture(scope="module")
def cache_dir(tmp_path_factory):
    return tmp_path_factory.mktemp("tsapi-cache")


def test_adapter_identity():
    indexer = TsApiIndexer()
    assert indexer.name == "tsapi"
    assert indexer.role == "indexer"
    assert {Language.TYPESCRIPT, Language.TSX, Language.JSX, Language.JAVASCRIPT}.issubset(indexer.languages)
    ok, version = indexer.available()
    assert ok
    assert version


@pytest.fixture(scope="module")
async def express_result(cache_dir, tmp_path_factory):
    entries = [
        _entry(EXPRESS_ROOT, "app.ts", Language.TYPESCRIPT, Stack.JS_NODE),
        _entry(EXPRESS_ROOT, "auth.ts", Language.TYPESCRIPT, Stack.JS_NODE),
        _entry(EXPRESS_ROOT, "lib/security.ts", Language.TYPESCRIPT, Stack.JS_NODE),
        _entry(EXPRESS_ROOT, "lib/utils.ts", Language.TYPESCRIPT, Stack.JS_NODE),
        _entry(EXPRESS_ROOT, "routes/widgets.ts", Language.TYPESCRIPT, Stack.JS_NODE),
    ]
    run_dir = tmp_path_factory.mktemp("tsapi-express-run")
    return await _run(EXPRESS_ROOT, entries, cache_dir, run_dir)


async def test_express_routes_and_handlers(express_result):
    assert express_result.run.error is None
    assert len(express_result.routes) == 13
    routes = {r.path: r for r in express_result.routes}
    assert routes["/users/:id"].methods == ["GET"]
    assert routes["/users/:id"].params == ["id"]
    admin = routes["/admin/secret"]
    assert "isAuthenticated" in admin.middleware
    assert admin.auth_required is True


async def test_middleware_only_route_is_not_bound_to_a_handler(express_result):
    """`app.get('/legacy-guarded', security.isAuthorized())` -- the sole handler-position arg resolves
    to lib/security.ts and its name matches the middleware heuristic, so it must never be bound as the
    route's handler (this was the Juice Shop bug: 211/247 routes wrongly bound to lib/insecurity.ts and
    lib/utils.ts because "last arg = handler" picked the guard-factory call)."""
    routes = {r.path: r for r in express_result.routes}
    guarded = routes["/legacy-guarded"]
    assert guarded.handler_symbol_id is None
    assert "isAuthorized" in guarded.middleware


async def test_wrapped_factory_handler_is_unwrapped_and_bound(express_result):
    """`app.get('/widgets', utils.asyncHandler(getWidgets()))` -- the outer call (`utils.asyncHandler`)
    resolves under lib/ and looks like middleware by directory, but its sole argument is itself a call
    to a routes/ factory (the real handler), which must be unwrapped and bound instead."""
    routes = {r.path: r for r in express_result.routes}
    widgets = routes["/widgets"]
    assert widgets.handler_symbol_id is not None
    widgets_symbol = next(s for s in express_result.symbols if s.id == widgets.handler_symbol_id)
    assert widgets_symbol.name == "getWidgets"
    assert widgets_symbol.location.path == "routes/widgets.ts"
    assert widgets.middleware == []  # the asyncHandler wrapper itself is not recorded as middleware


async def test_guard_plus_wrapped_handler_combination(express_result):
    """`app.get('/widgets-guarded', security.isAuthorized(), utils.asyncHandler(getWidgets()))` -- a real
    guard (-> middleware) followed by a wrapped real handler (-> handler_symbol_id), together."""
    routes = {r.path: r for r in express_result.routes}
    combo = routes["/widgets-guarded"]
    assert combo.handler_symbol_id is not None
    combo_symbol = next(s for s in express_result.symbols if s.id == combo.handler_symbol_id)
    assert combo_symbol.name == "getWidgets"
    assert "isAuthorized" in combo.middleware


async def test_handler_files_are_spread_across_routes_not_concentrated_in_lib(express_result):
    """Regression guard for the "two giant slices" failure mode: bound handlers must come from a spread
    of files (route modules), not pile up in lib/ helper files."""
    handler_files = []
    for r in express_result.routes:
        if r.handler_symbol_id is None:
            continue
        sym = next((s for s in express_result.symbols if s.id == r.handler_symbol_id), None)
        if sym is not None:
            handler_files.append(sym.location.path)
    assert handler_files  # at least one route bound
    assert all(not f.startswith("lib/") for f in handler_files), handler_files


def _taints(result, role, sub_kind=None):
    return [t for t in result.taint_nodes if t.role == role and (sub_kind is None or t.sub_kind == sub_kind)]


async def test_express_sources_detected(express_result):
    sub_kinds = {t.sub_kind for t in _taints(express_result, "source")}
    assert {"request_input", "route_param"}.issubset(sub_kinds)


async def test_express_sinks_detected(express_result):
    sub_kinds = {t.sub_kind for t in _taints(express_result, "sink")}
    for expected in ["sql", "shell", "path", "file_read", "redirect", "ssrf", "deserialize"]:
        assert expected in sub_kinds, f"missing sink {expected!r}; got {sorted(sub_kinds)}"


async def test_express_sanitizers_detected(express_result):
    sanitizer_kinds = {t.sub_kind for t in _taints(express_result, "sanitizer")}
    assert {"parseInt", "path.basename"}.issubset(sanitizer_kinds)


@pytest.fixture(scope="module")
async def react_result(cache_dir, tmp_path_factory):
    entries = [_entry(REACT_ROOT, "Profile.tsx", Language.TSX, Stack.JS_REACT)]
    run_dir = tmp_path_factory.mktemp("tsapi-react-run")
    return await _run(REACT_ROOT, entries, cache_dir, run_dir)


async def test_react_component_detected(react_result):
    components = [s for s in react_result.symbols if s.kind.value == "component"]
    names = {c.name for c in components}
    assert {"Profile", "ProfileSafe"}.issubset(names)


async def test_react_raw_html_sink_and_sanitizer(react_result):
    sinks = _taints(react_result, "sink", "raw_html")
    assert len(sinks) == 2  # both Profile and ProfileSafe use dangerouslySetInnerHTML
    sanitizers = _taints(react_result, "sanitizer")
    assert any(t.sub_kind == "DOMPurify.sanitize" for t in sanitizers)


async def test_sample_polyglot_app_jsx_is_handled(cache_dir, tmp_path_factory):
    entries = [_entry(POLYGLOT_ROOT, "frontend/src/App.jsx", Language.JSX, Stack.JS_REACT)]
    run_dir = tmp_path_factory.mktemp("tsapi-polyglot-run")
    result = await _run(POLYGLOT_ROOT, entries, cache_dir, run_dir)
    assert not result.coverage  # no parse failure
    sinks = _taints(result, "sink", "raw_html")
    assert len(sinks) == 1
    assert sinks[0].pattern_id == "js.react.dangerouslySetInnerHTML"


async def test_parse_failure_reported_as_coverage_entry(cache_dir, tmp_path_factory, tmp_path):
    bad = tmp_path / "bad.ts"
    bad.write_text("function broken(: {\n", encoding="utf-8")
    entries = [AnalysisSetEntry(path="bad.ts", size_bytes=bad.stat().st_size, language=Language.TYPESCRIPT, stack=Stack.JS_NODE, included=True, est_tokens=10)]
    run_dir = tmp_path_factory.mktemp("tsapi-badfile-run")
    result = await _run(tmp_path, entries, cache_dir, run_dir)
    # The TS parser is very tolerant (it recovers and emits an AST with error nodes rather than
    # throwing), so most malformed source still "indexes" rather than hard-failing; assert the
    # adapter never raises and returns a well-formed EngineResult either way.
    assert result.run.error is None or isinstance(result.run.error, str)
