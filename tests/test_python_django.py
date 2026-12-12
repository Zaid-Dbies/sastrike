from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, Stack
from sastrike.engine.base import EngineContext
from sastrike.engine.python.ast_indexer import PythonAstIndexer

ROOT = Path(__file__).parent / "fixtures" / "python" / "djangoapp"


def _entry(path: str) -> AnalysisSetEntry:
    p = ROOT / path
    return AnalysisSetEntry(path=path, size_bytes=p.stat().st_size, language=Language.PYTHON, stack=Stack.PYTHON_DJANGO, included=True, est_tokens=100)


@pytest.fixture(scope="module")
async def result():
    entries = [_entry("views.py"), _entry("urls.py")]
    aset = AnalysisSet(
        target_root=str(ROOT), stacks=[], entries=entries, included_files=2, included_bytes=100, included_tokens=100,
        excluded_files=0, excluded_by_reason={}, rules_source="test",
    )
    ctx = EngineContext(
        run_id="test", target_root=ROOT, run_dir=Path("/tmp/sastrike-test-django"),
        out_dir=Path("/tmp/sastrike-test-django/engines/python-ast"), cache_dir=Path("/tmp/sastrike-test-django-cache"),
        aset=aset, files=entries, stacks=[], config={},
    )
    return await PythonAstIndexer().run(ctx)


async def test_django_routes_bound_to_views(result):
    routes = {r.name: r for r in result.routes}
    assert set(routes) == {"user-detail", "search", "profile"}

    user_detail = routes["user-detail"]
    assert user_detail.path == "users/<int:user_id>/"
    assert user_detail.params == ["user_id"]
    assert user_detail.handler_symbol_id is not None
    assert user_detail.handler_raw == "views.user_detail"

    profile = routes["profile"]
    assert profile.handler_raw == "views.ProfileView.as_view()"
    assert profile.handler_symbol_id is not None  # resolved to the ProfileView class symbol
    assert profile.params == ["pk"]


async def test_django_sql_sink_and_get_source(result):
    sinks = [t for t in result.taint_nodes if t.role == "sink"]
    assert any(t.sub_kind == "sql" for t in sinks)
    sources = [t for t in result.taint_nodes if t.role == "source"]
    assert any(t.sub_kind == "request_input" and "django" in t.pattern_id for t in sources)
