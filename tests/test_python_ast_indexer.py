from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, Stack
from sastrike.engine.base import EngineContext
from sastrike.engine.python.ast_indexer import PythonAstIndexer

FLASK_ROOT = Path(__file__).parent / "fixtures" / "python" / "flaskapp"
POLYGLOT_ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"


def _entry(root: Path, path: str, stack: Stack | None) -> AnalysisSetEntry:
    p = root / path
    return AnalysisSetEntry(path=path, size_bytes=p.stat().st_size, language=Language.PYTHON, stack=stack, included=True, est_tokens=100)


async def _run(root: Path, entries: list[AnalysisSetEntry]):
    aset = AnalysisSet(
        target_root=str(root), stacks=[], entries=entries, included_files=len(entries), included_bytes=100,
        included_tokens=100, excluded_files=0, excluded_by_reason={}, rules_source="test",
    )
    ctx = EngineContext(
        run_id="test", target_root=root, run_dir=Path("/tmp/sastrike-test-python-ast"),
        out_dir=Path("/tmp/sastrike-test-python-ast/engines/python-ast"), cache_dir=Path("/tmp/sastrike-test-python-ast-cache"),
        aset=aset, files=entries, stacks=[], config={},
    )
    return await PythonAstIndexer().run(ctx)


@pytest.fixture(scope="module")
async def flask_result():
    entries = [_entry(FLASK_ROOT, "app.py", Stack.PYTHON_FLASK)]
    return await _run(FLASK_ROOT, entries)


def test_adapter_identity():
    indexer = PythonAstIndexer()
    assert indexer.name == "python-ast"
    assert indexer.role == "indexer"
    assert Language.PYTHON in indexer.languages
    ok, version = indexer.available()
    assert ok
    assert "python" in version


async def test_routes_bound_to_handlers(flask_result):
    routes = {r.path: r for r in flask_result.routes}
    assert len(flask_result.routes) == 11
    for path in ["/users/<int:user_id>", "/ping", "/files/<path:filename>", "/go", "/fetch", "/import-data"]:
        assert path in routes, routes.keys()
        r = routes[path]
        assert r.handler_symbol_id is not None
        assert r.stack == Stack.PYTHON_FLASK

    assert routes["/users/<int:user_id>"].params == ["user_id"]
    assert routes["/files/<path:filename>"].params == ["filename"]


async def test_auth_guard_derives_auth_required(flask_result):
    routes = {r.path: r for r in flask_result.routes}
    admin = routes["/admin/secret"]
    assert admin.auth_required is True
    assert "login_required" in admin.middleware
    # a route with no guard decorator has unknown (None), not False
    assert routes["/users/<int:user_id>"].auth_required is None


def _taints(result, role, sub_kind=None):
    return [t for t in result.taint_nodes if t.role == role and (sub_kind is None or t.sub_kind == sub_kind)]


async def test_sinks_detected(flask_result):
    by_kind = {}
    for t in _taints(flask_result, "sink"):
        by_kind.setdefault(t.sub_kind, []).append(t)
    for expected in ["sql", "shell", "path", "file_read", "redirect", "ssrf", "deserialize"]:
        assert expected in by_kind, f"missing sink sub_kind {expected!r}; got {sorted(by_kind)}"


async def test_sources_detected(flask_result):
    sources = _taints(flask_result, "source")
    sub_kinds = {t.sub_kind for t in sources}
    assert "request_input" in sub_kinds  # request.args / request.data
    assert "route_param" in sub_kinds


async def test_sanitizers_and_decoys_detected(flask_result):
    sanitizers = {t.sub_kind for t in _taints(flask_result, "sanitizer")}
    assert {"shlex.quote", "secure_filename", "int()"}.issubset(sanitizers)

    # decoy routes still parse cleanly and their handlers are bound
    routes = {r.path: r for r in flask_result.routes}
    assert routes["/users-safe/<int:user_id>"].handler_symbol_id is not None
    assert routes["/ping-safe"].handler_symbol_id is not None


async def test_sample_polyglot_tool_py_is_handled():
    entries = [_entry(POLYGLOT_ROOT, "scripts/tool.py", Stack.PYTHON_GENERIC)]
    result = await _run(POLYGLOT_ROOT, entries)
    assert not result.coverage  # no parse failure
    shell_sinks = _taints(result, "sink", "shell")
    assert len(shell_sinks) == 1
    assert "subprocess.run" in shell_sinks[0].snippet


async def test_parse_failure_reported_as_coverage_entry(tmp_path):
    bad = tmp_path / "bad.py"
    bad.write_text("def broken(:\n    pass\n", encoding="utf-8")
    entries = [AnalysisSetEntry(path="bad.py", size_bytes=bad.stat().st_size, language=Language.PYTHON, stack=Stack.PYTHON_GENERIC, included=True, est_tokens=10)]
    result = await _run(tmp_path, entries)
    assert len(result.coverage) == 1
    assert result.coverage[0].status.value == "parse-failed"
    assert result.symbols == []
