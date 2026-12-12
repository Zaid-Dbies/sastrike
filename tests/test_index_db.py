from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.contracts.codeindex import (
    EdgeKind,
    EngineRun,
    Flow,
    FlowEdge,
    Reference,
    ReferenceKind,
    Route,
    Symbol,
    SymbolKind,
    TaintNode,
)
from sastrike.contracts.finding import Confidence, Location
from sastrike.contracts.index import Language, Stack
from sastrike.index.db import CodeIndexDB


@pytest.fixture
def db(tmp_path: Path) -> CodeIndexDB:
    d = CodeIndexDB(tmp_path / "index.sqlite")
    yield d
    d.close()


def _sym(id_: str, name: str, kind: SymbolKind = SymbolKind.CLASS, file: str = "a.php",
         line: int = 1, parent_id: str | None = None) -> Symbol:
    return Symbol(
        id=id_, stack=Stack.PHP_LARAVEL, language=Language.PHP, kind=kind, name=name,
        qualified_name=name, location=Location(path=file, start_line=line), parent_id=parent_id,
        parser="treesitter",
    )


def test_schema_created_and_reset(db: CodeIndexDB) -> None:
    db.upsert_symbols([_sym("s1", "Foo")])
    assert len(db.symbols()) == 1
    db.reset()
    assert db.symbols() == []


def test_symbol_roundtrip_and_filters(db: CodeIndexDB) -> None:
    cls = _sym("c1", "UserController", kind=SymbolKind.CLASS, file="app/UserController.php", line=5)
    method = _sym("m1", "show", kind=SymbolKind.METHOD, file="app/UserController.php", line=10, parent_id="c1")
    method = method.model_copy(update={"qualified_name": "UserController::show"})
    db.upsert_symbols([cls, method])

    assert db.symbol("c1").name == "UserController"
    assert db.symbol("missing") is None
    assert db.symbol_by_qualified_name("UserController::show").id == "m1"
    assert len(db.symbols(kind="method")) == 1
    assert len(db.symbols(file="app/UserController.php")) == 2
    assert len(db.symbols(name_like="UserController")) == 2  # class + qualified_name of its method both match
    assert len(db.symbols(name_like="show")) == 1


def test_references(db: CodeIndexDB) -> None:
    ref = Reference(
        id="r1", kind=ReferenceKind.CALL, from_symbol_id="m1", target_name="DB::select",
        location=Location(path="a.php", start_line=3),
    )
    db.upsert_references([ref])
    assert db.references_from("m1")[0].target_name == "DB::select"
    assert db.references_to(target_name="DB::select")[0].id == "r1"
    resolved = ref.model_copy(update={"target_symbol_id": "sym-db-select"})
    db.upsert_references([resolved])
    assert db.references_to(target_symbol_id="sym-db-select")[0].id == "r1"


def test_routes(db: CodeIndexDB) -> None:
    route = Route(
        id="rt1", stack=Stack.PHP_LARAVEL, methods=["GET"], path="/user/{id}", handler_raw="UserController@show",
        handler_symbol_id="m1", location=Location(path="routes/web.php", start_line=6),
    )
    db.upsert_routes([route])
    assert db.routes()[0].path == "/user/{id}"
    assert len(db.routes(method="GET")) == 1
    assert len(db.routes(method="POST")) == 0
    assert len(db.routes(path_like="user")) == 1
    assert db.route("rt1").handler_raw == "UserController@show"


def test_taint_nodes(db: CodeIndexDB) -> None:
    t = TaintNode(
        id="t1", role="source", sub_kind="request_input", location=Location(path="a.php", start_line=4),
        symbol_id="m1", snippet="$x = $request->input('id');", pattern_id="laravel.request.input",
        engine="treesitter", confidence=Confidence.HIGH,
    )
    db.upsert_taint_nodes([t])
    assert db.taint_nodes(role="source")[0].id == "t1"
    assert db.taint_node("t1").sub_kind == "request_input"
    assert db.taint_nodes(symbol_id="m1") != []


def test_edges_and_reaches(db: CodeIndexDB) -> None:
    edges = [
        FlowEdge(id="e1", kind=EdgeKind.CALL, from_id="A", to_id="B", engine="test", confidence=Confidence.HIGH),
        FlowEdge(id="e2", kind=EdgeKind.CALL, from_id="B", to_id="C", engine="test", confidence=Confidence.HIGH),
        FlowEdge(id="e3", kind=EdgeKind.CALL, from_id="B", to_id="D", engine="test", confidence=Confidence.HIGH),
        FlowEdge(id="e4", kind=EdgeKind.CALL, from_id="D", to_id="C", engine="test", confidence=Confidence.HIGH),
    ]
    db.upsert_edges(edges)
    assert {e.id for e in db.edges_from("B")} == {"e2", "e3"}
    assert {e.id for e in db.edges_to("C")} == {"e2", "e4"}

    paths = db.reaches("A", "C")
    assert len(paths) == 2
    reconstructed = {tuple(e.id for e in p) for p in paths}
    assert ("e1", "e2") in reconstructed
    assert ("e1", "e3", "e4") in reconstructed

    assert db.reaches("A", "nonexistent") == []


def test_reaches_respects_max_depth(db: CodeIndexDB) -> None:
    edges = [
        FlowEdge(id=f"e{i}", kind=EdgeKind.CALL, from_id=str(i), to_id=str(i + 1), engine="t", confidence=Confidence.HIGH)
        for i in range(5)
    ]
    db.upsert_edges(edges)
    assert db.reaches("0", "5", max_depth=10) != []
    assert db.reaches("0", "5", max_depth=2) == []


def test_flows(db: CodeIndexDB) -> None:
    flow = Flow(
        id="f1", source_id="t1", sink_id="t2", edge_ids=[], engine="index-heuristic", complete=False,
        confidence=Confidence.LOW,
    )
    db.upsert_flows([flow])
    assert db.flows(source_id="t1")[0].id == "f1"
    assert db.flows(complete=False) != []
    assert db.flows(complete=True) == []


def test_coverage(db: CodeIndexDB) -> None:
    from sastrike.contracts.codeindex import CoverageEntry

    entry = CoverageEntry(path="a.php", language=Language.PHP, stack=Stack.PHP_LARAVEL, status="indexed-only")
    db.upsert_coverage([entry])
    assert db.coverage()[0].path == "a.php"
    assert db.coverage(status="indexed-only") != []
    assert db.coverage(status="skipped") == []


def test_engine_runs_and_summary(db: CodeIndexDB) -> None:
    from datetime import UTC, datetime

    run = EngineRun(
        engine="treesitter", version="0.26", stack=None, started_at=datetime.now(UTC), finished_at=datetime.now(UTC),
        exit_code=0, files_in_scope=3, findings=0,
    )
    db.record_engine_run(run)
    db.set_meta("target_root", "/tmp/x")
    db.upsert_files([("a.php", "php", "php-laravel", "digest", 100)])
    db.upsert_symbols([_sym("c1", "Foo")])

    runs = db.engine_runs()
    assert len(runs) == 1
    assert runs[0].engine == "treesitter"

    summary = db.summary()
    assert summary.target_root == "/tmp/x"
    assert summary.files_indexed == 1
    assert summary.symbols == 1
    assert Stack.PHP_LARAVEL in summary.stacks


def test_file_context(db: CodeIndexDB) -> None:
    db.upsert_symbols([_sym("c1", "UserController", file="a.php")])
    ctx = db.file_context("a.php")
    assert ctx["path"] == "a.php"
    assert len(ctx["symbols"]) == 1


def test_slices_table_migrates_missing_module_route_ids(tmp_path: Path) -> None:
    import sqlite3
    path = tmp_path / "index.sqlite"
    db = CodeIndexDB(path)
    db.close()
    conn = sqlite3.connect(path)
    conn.execute("ALTER TABLE slices DROP COLUMN module_route_ids_json")   # simulate a pre-redesign index
    conn.execute("INSERT INTO slices (id,name,stack,root_ids_json,symbol_ids_json,file_paths_json,"
                 "taint_node_ids_json,flow_ids_json,est_tokens,depth,truncated) "
                 "VALUES ('s','n','php-laravel','[\"r1\"]','[]','[]','[]','[]',0,0,0)")
    conn.commit()
    conn.close()
    db = CodeIndexDB(path)
    [s] = db.slices()
    assert s.module_route_ids == ["r1"]   # falls back to root_ids
    db.close()
