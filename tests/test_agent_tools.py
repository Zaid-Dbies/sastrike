"""Tests for agents/tools.py `build_tools` — the 6 read-only tools exposed to AI agents through the
router's tool-calling loop. Path safety, not-in-analysis-set, truncation, and the untrusted-input
wrapper are exercised over a tmp copy of tests/fixtures/sample-polyglot (the redacted view is just a
copy of the fixture files here — redaction itself is redactor.py, tested separately)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from sastrike.agents.boundary import BOUNDARY_CLAUSE
from sastrike.agents.tools import MAX_RESULT_CHARS, build_tools
from sastrike.contracts.codeindex import (
    Confidence,
    EdgeKind,
    FlowEdge,
    Route,
    Symbol,
    SymbolKind,
    TaintNode,
)
from sastrike.contracts.finding import Engine, Location
from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, Stack
from sastrike.index.db import CodeIndexDB
from sastrike.target.analysis_set import build_analysis_set
from sastrike.target.loader import Target
from sastrike.target.stack_detect import detect_stacks

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"
CONTROLLER = "app/Http/Controllers/UserController.php"


def _real_aset() -> AnalysisSet:
    from sastrike.config import load_config

    cfg, _, _ = load_config()
    stacks = detect_stacks(FIXTURE_ROOT)
    target = Target(root=FIXTURE_ROOT, name="sample-polyglot")
    return build_analysis_set(target, cfg.analysis_set, stacks)


@pytest.fixture(scope="module")
def real_aset() -> AnalysisSet:
    return _real_aset()


@pytest.fixture
def redacted_root(tmp_path: Path) -> Path:
    """Copy the fixture files into a tmp redacted/ dir standing in for the real redacted view."""
    dest = tmp_path / "redacted"
    shutil.copytree(FIXTURE_ROOT, dest, symlinks=True)
    return dest


@pytest.fixture
def db(tmp_path: Path) -> CodeIndexDB:
    d = CodeIndexDB(tmp_path / "index.sqlite")
    yield d
    d.close()


def _tools_by_name(run, db, redacted_root, aset) -> dict:
    return {t.spec.name: t for t in build_tools(run, db, redacted_root, aset)}


# ---------------------------------------------------------------- path safety


@pytest.mark.asyncio
async def test_read_file_numbers_lines(db, redacted_root, real_aset):
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["read_file"].fn({"path": CONTROLLER, "start_line": 1, "end_line": None})

    assert f'source="tool:read_file:{CONTROLLER}"' in result
    assert "1| <?php" in result
    assert "namespace App\\Http\\Controllers;" in result
    # untrusted wrapper is present and closes with a matching digest
    assert "<untrusted " in result and "</untrusted " in result


@pytest.mark.asyncio
async def test_read_file_start_line_offset(db, redacted_root, real_aset):
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["read_file"].fn({"path": CONTROLLER, "start_line": 3, "end_line": 3})
    assert "3| " in result
    assert "1| " not in result


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.php",
        "/etc/passwd",
        "~/secret.php",
        "app\\Http\\Controllers\\UserController.php",
        "app/../../outside.php",
    ],
)
@pytest.mark.asyncio
async def test_read_file_rejects_unsafe_paths(db, redacted_root, real_aset, bad_path):
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["read_file"].fn({"path": bad_path, "start_line": 1, "end_line": None})
    payload = json.loads(result)
    assert payload == {"error": "invalid path"}


@pytest.mark.asyncio
async def test_read_file_symlink_escape_rejected(db, redacted_root, real_aset, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("secret content\n")
    link = redacted_root / "escape.php"
    link.symlink_to(outside)

    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["read_file"].fn({"path": "escape.php", "start_line": 1, "end_line": None})
    payload = json.loads(result)
    assert payload == {"error": "invalid path"}


@pytest.mark.asyncio
async def test_read_file_not_in_analysis_set(db, redacted_root, real_aset):
    """.env is a secret file: present under redacted_root, but excluded from the analysis set."""
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["read_file"].fn({"path": ".env", "start_line": 1, "end_line": None})
    payload = json.loads(result)
    assert payload == {"error": "not in analysis set"}


@pytest.mark.asyncio
async def test_read_file_missing_file_not_in_analysis_set(db, redacted_root, real_aset):
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["read_file"].fn({"path": "does/not/exist.php", "start_line": 1, "end_line": None})
    payload = json.loads(result)
    assert payload == {"error": "not in analysis set"}


@pytest.mark.asyncio
async def test_read_file_caps_at_400_lines_and_notes_more(db, redacted_root, real_aset):
    big_rel = "app/Http/Controllers/BigController.php"
    big_path = redacted_root / big_rel
    big_path.parent.mkdir(parents=True, exist_ok=True)
    big_path.write_text("\n".join(f"line {i}" for i in range(1, 901)) + "\n")

    aset = real_aset.model_copy(
        update={
            "entries": [
                *real_aset.entries,
                AnalysisSetEntry(
                    path=big_rel, size_bytes=big_path.stat().st_size, language=Language.PHP, included=True,
                    est_tokens=100,
                ),
            ]
        }
    )
    tools = _tools_by_name(None, db, redacted_root, aset)
    result = await tools["read_file"].fn({"path": big_rel, "start_line": 1, "end_line": None})
    assert "1| line 1" in result
    assert "400| line 400" in result
    assert "401| line 401" not in result
    assert "call again with start_line=401" in result


# ---------------------------------------------------------------- truncation + untrusted wrapper


@pytest.mark.asyncio
async def test_result_is_truncated_and_wrapped(db, redacted_root, real_aset):
    big_rel = "resources/views/huge.blade.php"
    big_path = redacted_root / big_rel
    big_path.parent.mkdir(parents=True, exist_ok=True)
    big_path.write_text("x" * 20_000)

    aset = real_aset.model_copy(
        update={
            "entries": [
                *real_aset.entries,
                AnalysisSetEntry(
                    path=big_rel, size_bytes=big_path.stat().st_size, language=Language.HTML, included=True,
                    est_tokens=100,
                ),
            ]
        }
    )
    tools = _tools_by_name(None, db, redacted_root, aset)
    result = await tools["read_file"].fn({"path": big_rel, "start_line": 1, "end_line": None})

    assert "[truncated]" in result
    # capped BEFORE wrapping: the untrusted wrapper's own tags must survive past the cap
    assert result.startswith("<untrusted ")
    assert result.rstrip().endswith(">") and "</untrusted " in result
    body_start = result.index(">") + 1
    assert len(result) - body_start < MAX_RESULT_CHARS + 500  # wrapper overhead only, body itself was capped


@pytest.mark.asyncio
async def test_tool_descriptions_mention_untrusted(db, redacted_root, real_aset):
    for tool in build_tools(None, db, redacted_root, real_aset):
        assert "untrusted" in tool.spec.description.lower()


# ---------------------------------------------------------------- grep


@pytest.mark.asyncio
async def test_grep_finds_matches_in_included_files(db, redacted_root, real_aset):
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["grep"].fn({"pattern": "DB::select", "glob": None, "max_results": None})
    assert f"{CONTROLLER}:" in result
    assert "DB::select" in result


@pytest.mark.asyncio
async def test_grep_respects_glob(db, redacted_root, real_aset):
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["grep"].fn({"pattern": "namespace", "glob": "*.py", "max_results": None})
    assert "namespace" not in result or "(no matches)" in result
    assert CONTROLLER not in result


@pytest.mark.asyncio
async def test_grep_invalid_regex(db, redacted_root, real_aset):
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["grep"].fn({"pattern": "(unclosed", "glob": None, "max_results": None})
    payload = json.loads(result)
    assert "error" in payload


@pytest.mark.asyncio
async def test_grep_pattern_too_long(db, redacted_root, real_aset):
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["grep"].fn({"pattern": "a" * 300, "glob": None, "max_results": None})
    payload = json.loads(result)
    assert "error" in payload


# ---------------------------------------------------------------- file_context / search_symbol / reaches / route_info


def _controller_symbol() -> Symbol:
    return Symbol(
        id="sym-controller",
        stack=Stack.PHP_LARAVEL,
        language=Language.PHP,
        kind=SymbolKind.CLASS,
        name="UserController",
        qualified_name="App\\Http\\Controllers\\UserController",
        location=Location(path=CONTROLLER, start_line=8, end_line=23),
        parser="tree-sitter",
    )


def _controller_method(parent_id: str) -> Symbol:
    return Symbol(
        id="sym-show",
        stack=Stack.PHP_LARAVEL,
        language=Language.PHP,
        kind=SymbolKind.METHOD,
        name="show",
        qualified_name="App\\Http\\Controllers\\UserController::show",
        location=Location(path=CONTROLLER, start_line=10, end_line=17),
        parent_id=parent_id,
        parser="tree-sitter",
    )


@pytest.mark.asyncio
async def test_file_context_reports_symbols_routes_taint(db, redacted_root, real_aset):
    controller = _controller_symbol()
    method = _controller_method(controller.id)
    db.upsert_symbols([controller, method])

    # db.file_context() matches routes by the ROUTE's own location, not the handler's file — put it
    # in the controller file so it shows up for this file_context(CONTROLLER) call.
    route = Route(
        id="route-1", stack=Stack.PHP_LARAVEL, methods=["GET"], path="/user/{id}",
        handler_raw="UserController@show", handler_symbol_id=method.id,
        middleware=["auth"], location=Location(path=CONTROLLER, start_line=6),
        auth_required=True,
    )
    db.upsert_routes([route])

    sink = TaintNode(
        id="taint-sink-1", role="sink", sub_kind="sql", location=Location(path=CONTROLLER, start_line=15),
        symbol_id=method.id, snippet="DB::select(...)", pattern_id="laravel.db.select",
        engine=Engine.INDEX_HEURISTIC, confidence=Confidence.HIGH,
    )
    db.upsert_taint_nodes([sink])

    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["file_context"].fn({"path": CONTROLLER})
    assert f'source="tool:file_context:{CONTROLLER}"' in result

    inner = result.split("\n", 1)[1].rsplit("\n", 1)[0]
    payload = json.loads(inner)
    assert payload["path"] == CONTROLLER
    qns = {s["qualified_name"] for s in payload["symbols"]}
    assert "App\\Http\\Controllers\\UserController" in qns
    assert "App\\Http\\Controllers\\UserController::show" in qns
    assert payload["routes"][0]["path"] == "/user/{id}"
    assert payload["routes"][0]["auth_required"] is True
    assert payload["taint_nodes"][0]["sub_kind"] == "sql"


@pytest.mark.asyncio
async def test_file_context_not_in_analysis_set(db, redacted_root, real_aset):
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["file_context"].fn({"path": ".env"})
    assert json.loads(result) == {"error": "not in analysis set"}


@pytest.mark.asyncio
async def test_search_symbol_finds_by_name_and_kind(db, redacted_root, real_aset):
    controller = _controller_symbol()
    method = _controller_method(controller.id)
    db.upsert_symbols([controller, method])

    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["search_symbol"].fn({"name": "UserController", "kind": None})
    payload = json.loads(result.split("\n", 1)[1].rsplit("\n", 1)[0])
    names = {s["qualified_name"] for s in payload}
    assert "App\\Http\\Controllers\\UserController" in names
    assert "App\\Http\\Controllers\\UserController::show" in names

    result_kind = await tools["search_symbol"].fn({"name": "show", "kind": "method"})
    payload_kind = json.loads(result_kind.split("\n", 1)[1].rsplit("\n", 1)[0])
    assert all(s["kind"] == "method" for s in payload_kind)


@pytest.mark.asyncio
async def test_reaches_returns_edge_path(db, redacted_root, real_aset):
    edge = FlowEdge(
        id="edge-1", kind=EdgeKind.ASSIGN, from_id="node-source", to_id="node-sink",
        location=Location(path=CONTROLLER, start_line=11), engine=Engine.INDEX_HEURISTIC,
        confidence=Confidence.HIGH,
    )
    db.upsert_edges([edge])

    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["reaches"].fn({"source_node_id": "node-source", "sink_node_id": "node-sink"})
    payload = json.loads(result.split("\n", 1)[1].rsplit("\n", 1)[0])
    assert len(payload) == 1
    assert payload[0][0]["from_id"] == "node-source"
    assert payload[0][0]["to_id"] == "node-sink"
    assert payload[0][0]["path"] == CONTROLLER


@pytest.mark.asyncio
async def test_reaches_no_path_returns_empty_list(db, redacted_root, real_aset):
    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["reaches"].fn({"source_node_id": "nowhere", "sink_node_id": "nothing"})
    payload = json.loads(result.split("\n", 1)[1].rsplit("\n", 1)[0])
    assert payload == []


@pytest.mark.asyncio
async def test_route_info_matches_by_path_substring(db, redacted_root, real_aset):
    route = Route(
        id="route-2", stack=Stack.PHP_LARAVEL, methods=["GET"], path="/user/{id}",
        handler_raw="UserController@show", middleware=["auth"],
        location=Location(path="routes/web.php", start_line=6), auth_required=True,
    )
    db.upsert_routes([route])

    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["route_info"].fn({"path_or_id": "/user"})
    payload = json.loads(result.split("\n", 1)[1].rsplit("\n", 1)[0])
    assert len(payload) == 1
    assert payload[0]["path"] == "/user/{id}"
    assert payload[0]["auth_required"] is True


@pytest.mark.asyncio
async def test_route_info_matches_by_id(db, redacted_root, real_aset):
    route = Route(
        id="route-3", stack=Stack.PHP_LARAVEL, methods=["POST"], path="/user",
        handler_raw="UserController@store", location=Location(path="routes/web.php", start_line=8),
    )
    db.upsert_routes([route])

    tools = _tools_by_name(None, db, redacted_root, real_aset)
    result = await tools["route_info"].fn({"path_or_id": "route-3"})
    payload = json.loads(result.split("\n", 1)[1].rsplit("\n", 1)[0])
    assert len(payload) == 1
    assert payload[0]["handler"] == "UserController@store"


def test_boundary_clause_unused_import_sanity():
    # BOUNDARY_CLAUSE isn't emitted by the tools themselves (that's the agent's system prompt) — this
    # just guards against a stray import removal since it's referenced for readers of this file.
    assert "untrusted" in BOUNDARY_CLAUSE.lower()
