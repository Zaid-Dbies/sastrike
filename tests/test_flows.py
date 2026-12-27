from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.contracts.codeindex import (
    EdgeKind,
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
from sastrike.index.flows import build_structural_edges, join_intraprocedural, resolve_handler


@pytest.fixture
def db(tmp_path: Path) -> CodeIndexDB:
    d = CodeIndexDB(tmp_path / "index.sqlite")
    yield d
    d.close()


def _sym(id_: str, name: str, qn: str, kind: SymbolKind = SymbolKind.CLASS, file: str = "a.php",
         line: int = 1, parent_id: str | None = None, signature: str | None = None) -> Symbol:
    return Symbol(
        id=id_, stack=Stack.PHP_LARAVEL, language=Language.PHP, kind=kind, name=name, qualified_name=qn,
        location=Location(path=file, start_line=line), parent_id=parent_id, parser="treesitter", signature=signature,
    )


def _seed_controller(db: CodeIndexDB) -> tuple[Symbol, Symbol]:
    cls = _sym("cls1", "UserController", "App\\Http\\Controllers\\UserController", file="app/UserController.php")
    method = _sym("m1", "show", "App\\Http\\Controllers\\UserController::show", kind=SymbolKind.METHOD,
                   file="app/UserController.php", line=10, parent_id="cls1")
    db.upsert_symbols([cls, method])
    return cls, method


def test_resolve_handler_at_syntax(db: CodeIndexDB) -> None:
    _seed_controller(db)
    sym = resolve_handler(db, "UserController@show")
    assert sym is not None
    assert sym.id == "m1"


def test_resolve_handler_array_syntax(db: CodeIndexDB) -> None:
    _seed_controller(db)
    sym = resolve_handler(db, "[UserController::class, 'show']")
    assert sym is not None and sym.id == "m1"


def test_resolve_handler_invokable(db: CodeIndexDB) -> None:
    cls = _sym("cls1", "PingController", "App\\Http\\Controllers\\PingController", file="app/Ping.php")
    invoke = _sym("m1", "__invoke", "App\\Http\\Controllers\\PingController::__invoke", kind=SymbolKind.METHOD,
                   file="app/Ping.php", line=8, parent_id="cls1")
    db.upsert_symbols([cls, invoke])
    sym = resolve_handler(db, "PingController::class")
    assert sym is not None and sym.id == "m1"


def _seed_controller_as_indexed(db: CodeIndexDB) -> None:
    """The shape a real Laravel index has: tree-sitter records the class with kind `class` and no
    methods under it, php-parser records the same class with kind `controller` and owns the methods."""
    qn = "App\\Http\\Controllers\\Api\\EventController"
    ts_class = _sym("ts-cls", "EventController", qn, file="app/Api/EventController.php", line=10)
    pp_class = _sym("pp-cls", "EventController", qn, kind=SymbolKind.CONTROLLER, file="app/Api/EventController.php",
                    line=10).model_copy(update={"parser": "php-parser"})
    method = _sym("pp-m", "index", f"{qn}::index", kind=SymbolKind.METHOD, file="app/Api/EventController.php",
                  line=12, parent_id="pp-cls").model_copy(update={"parser": "php-parser"})
    db.upsert_symbols([ts_class, pp_class, method])


def test_resolve_handler_when_class_is_indexed_by_two_parsers(db: CodeIndexDB) -> None:
    _seed_controller_as_indexed(db)
    sym = resolve_handler(db, "EventController@index")
    assert sym is not None and sym.id == "pp-m"


def test_resolve_handler_finds_class_recorded_only_as_controller(db: CodeIndexDB) -> None:
    cls = _sym("cls1", "UserController", "App\\Http\\Controllers\\UserController", kind=SymbolKind.CONTROLLER,
               file="app/UserController.php")
    method = _sym("m1", "show", "App\\Http\\Controllers\\UserController::show", kind=SymbolKind.METHOD,
                  file="app/UserController.php", line=10, parent_id="cls1")
    db.upsert_symbols([cls, method])
    sym = resolve_handler(db, "UserController@show")
    assert sym is not None and sym.id == "m1"


def test_resolve_handler_bare_class_string_is_invokable(db: CodeIndexDB) -> None:
    cls = _sym("cls1", "FileUploader", "App\\Http\\Controllers\\Api\\FileUploader", file="app/FileUploader.php")
    invoke = _sym("m1", "__invoke", "App\\Http\\Controllers\\Api\\FileUploader::__invoke",
                  kind=SymbolKind.METHOD, file="app/FileUploader.php", line=12, parent_id="cls1")
    db.upsert_symbols([cls, invoke])
    sym = resolve_handler(db, "FileUploader")
    assert sym is not None and sym.id == "m1"


def test_resolve_handler_does_not_guess_between_same_named_controllers(db: CodeIndexDB) -> None:
    for i, ns in enumerate(("App\\Http\\Controllers", "App\\Http\\Controllers\\Admin")):
        cls = _sym(f"cls{i}", "ReportController", f"{ns}\\ReportController", kind=SymbolKind.CONTROLLER,
                   file=f"app/{i}/ReportController.php")
        method = _sym(f"m{i}", "index", f"{ns}\\ReportController::index", kind=SymbolKind.METHOD,
                      file=f"app/{i}/ReportController.php", line=9, parent_id=f"cls{i}")
        db.upsert_symbols([cls, method])
    assert resolve_handler(db, "ReportController@index") is None


def test_route_dispatch_edge_created(db: CodeIndexDB) -> None:
    _seed_controller(db)
    route = Route(
        id="rt1", stack=Stack.PHP_LARAVEL, methods=["GET"], path="/user/{id}", handler_raw="UserController@show",
        location=Location(path="routes/web.php", start_line=6),
    )
    db.upsert_routes([route])
    build_structural_edges(db)
    edges = db.edges_from("rt1")
    assert any(e.kind == EdgeKind.ROUTE_DISPATCH and e.to_id == "m1" for e in edges)


def test_call_edge_from_resolved_reference(db: CodeIndexDB) -> None:
    _seed_controller(db)
    ref = Reference(id="r1", kind=ReferenceKind.CALL, from_symbol_id="m1", target_symbol_id="cls1",
                     target_name="UserController", location=Location(path="app/UserController.php", start_line=11))
    db.upsert_references([ref])
    build_structural_edges(db)
    assert any(e.kind == EdgeKind.CALL and e.to_id == "cls1" for e in db.edges_from("m1"))


def test_model_bind_edge(db: CodeIndexDB) -> None:
    model = _sym("model1", "User", "App\\Models\\User", file="app/Models/User.php")
    db.upsert_symbols([model])
    route = Route(
        id="rt1", stack=Stack.PHP_LARAVEL, methods=["GET"], path="/user/{id}", handler_raw="X@y",
        route_model_bindings={"id": "App\\Models\\User"}, location=Location(path="routes/web.php", start_line=1),
    )
    db.upsert_routes([route])
    build_structural_edges(db)
    assert any(e.kind == EdgeKind.MODEL_BIND and e.to_id == "model1" for e in db.edges_from("rt1"))


def test_intraprocedural_join_without_sanitizer(db: CodeIndexDB) -> None:
    _, _method = _seed_controller(db)
    source = TaintNode(
        id="t-src", role="source", sub_kind="request_input", location=Location(path="a.php", start_line=11),
        symbol_id="m1", snippet="$id = $request->input('id');", pattern_id="laravel.request.input",
        engine="treesitter", confidence=Confidence.HIGH,
    )
    sink = TaintNode(
        id="t-sink", role="sink", sub_kind="sql", location=Location(path="a.php", start_line=12), symbol_id="m1",
        snippet='DB::select("... " . $id)', pattern_id="laravel.db.raw", engine="treesitter",
        confidence=Confidence.HIGH,
    )
    db.upsert_taint_nodes([source, sink])
    counts = join_intraprocedural(db)
    assert counts["flows"] == 1
    flows = db.flows(source_id="t-src", sink_id="t-sink")
    assert len(flows) == 1
    assert flows[0].complete is False
    assert flows[0].confidence == Confidence.LOW
    assert flows[0].sanitized_by == []


def test_intraprocedural_join_with_sanitizer_between(db: CodeIndexDB) -> None:
    _seed_controller(db)
    source = TaintNode(id="t-src", role="source", sub_kind="request_input", location=Location(path="a.php", start_line=11),
                        symbol_id="m1", snippet="x", pattern_id="p", engine="treesitter", confidence=Confidence.HIGH)
    sanitizer = TaintNode(id="t-san", role="sanitizer", sub_kind="intval", location=Location(path="a.php", start_line=12),
                           symbol_id="m1", snippet="y", pattern_id="p", engine="treesitter", confidence=Confidence.HIGH)
    sink = TaintNode(id="t-sink", role="sink", sub_kind="sql", location=Location(path="a.php", start_line=13),
                      symbol_id="m1", snippet="z", pattern_id="p", engine="treesitter", confidence=Confidence.HIGH)
    db.upsert_taint_nodes([source, sanitizer, sink])
    join_intraprocedural(db)
    flow = db.flows(source_id="t-src", sink_id="t-sink")[0]
    assert flow.sanitized_by == ["t-san"]


def test_no_flow_across_different_functions(db: CodeIndexDB) -> None:
    source = TaintNode(id="t-src", role="source", sub_kind="request_input", location=Location(path="a.php", start_line=1),
                        symbol_id="fn1", snippet="x", pattern_id="p", engine="treesitter", confidence=Confidence.HIGH)
    sink = TaintNode(id="t-sink", role="sink", sub_kind="sql", location=Location(path="a.php", start_line=1),
                      symbol_id="fn2", snippet="y", pattern_id="p", engine="treesitter", confidence=Confidence.HIGH)
    db.upsert_taint_nodes([source, sink])
    counts = join_intraprocedural(db)
    assert counts["flows"] == 0
