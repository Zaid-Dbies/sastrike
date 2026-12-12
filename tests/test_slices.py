from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.contracts.codeindex import (
    EdgeKind,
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
from sastrike.index.ids import edge_id
from sastrike.index.slices import build_slices, shared_files


@pytest.fixture
def db(tmp_path: Path) -> CodeIndexDB:
    d = CodeIndexDB(tmp_path / "index.sqlite")
    yield d
    d.close()


def _sym(id_: str, name: str, qn: str, kind: SymbolKind = SymbolKind.CLASS, file: str = "a.php",
         line: int = 1, parent_id: str | None = None, stack: Stack = Stack.PHP_LARAVEL,
         language: Language = Language.PHP) -> Symbol:
    return Symbol(
        id=id_, stack=stack, language=language, kind=kind, name=name, qualified_name=qn,
        location=Location(path=file, start_line=line), parent_id=parent_id, parser="treesitter",
    )


def _seed_route_and_handler(db: CodeIndexDB) -> None:
    cls = _sym("cls1", "UserController", "App\\Http\\Controllers\\UserController", file="app/UserController.php")
    method = _sym("m1", "show", "App\\Http\\Controllers\\UserController::show", kind=SymbolKind.METHOD,
                   file="app/UserController.php", line=10, parent_id="cls1")
    db.upsert_symbols([cls, method])
    db.upsert_files([("app/UserController.php", "php", "php-laravel", None, 200), ("routes/web.php", "php", "php-laravel", None, 20)])

    route = Route(
        id="rt1", stack=Stack.PHP_LARAVEL, methods=["GET"], path="/user/{id}", handler_raw="UserController@show",
        handler_symbol_id="m1", location=Location(path="routes/web.php", start_line=6),
    )
    db.upsert_routes([route])
    edge = FlowEdge(
        id=edge_id(EdgeKind.ROUTE_DISPATCH, "rt1", "m1", "routes/web.php", 6), kind=EdgeKind.ROUTE_DISPATCH,
        from_id="rt1", to_id="m1", engine="test", confidence=Confidence.HIGH,
    )
    db.upsert_edges([edge])


def test_build_slices_for_hand_inserted_route(db: CodeIndexDB) -> None:
    _seed_route_and_handler(db)
    slices = build_slices(db, max_tokens=60_000, max_depth=6)
    assert len(slices) == 1
    sl = slices[0]
    assert sl.root_ids == ["rt1"]
    assert "m1" in sl.symbol_ids
    assert "app/UserController.php" in sl.file_paths
    assert "routes/web.php" in sl.file_paths
    assert sl.est_tokens > 0
    assert sl.truncated is False
    assert "UserController" in sl.name

    persisted = db.slices()
    assert len(persisted) == 1
    assert db.slice(sl.id) is not None


def test_slice_includes_taint_and_flows(db: CodeIndexDB) -> None:
    _seed_route_and_handler(db)
    from sastrike.contracts.codeindex import Flow

    t_src = TaintNode(id="t1", role="source", sub_kind="request_input", location=Location(path="app/UserController.php", start_line=11),
                       symbol_id="m1", snippet="x", pattern_id="p", engine="treesitter", confidence=Confidence.HIGH)
    t_sink = TaintNode(id="t2", role="sink", sub_kind="sql", location=Location(path="app/UserController.php", start_line=12),
                        symbol_id="m1", snippet="y", pattern_id="p", engine="treesitter", confidence=Confidence.HIGH)
    db.upsert_taint_nodes([t_src, t_sink])
    flow = Flow(id="f1", source_id="t1", sink_id="t2", edge_ids=[], engine="index-heuristic", complete=False,
                confidence=Confidence.LOW)
    db.upsert_flows([flow])

    slices = build_slices(db, max_tokens=60_000, max_depth=6)
    sl = slices[0]
    assert {"t1", "t2"} <= set(sl.taint_node_ids)
    assert "f1" in sl.flow_ids


def test_multiple_routes_same_handler_class_group_into_one_slice(db: CodeIndexDB) -> None:
    cls = _sym("cls1", "UserController", "App\\Http\\Controllers\\UserController", file="app/UserController.php")
    show = _sym("m1", "show", "App\\Http\\Controllers\\UserController::show", kind=SymbolKind.METHOD,
                file="app/UserController.php", line=10, parent_id="cls1")
    profile = _sym("m2", "profile", "App\\Http\\Controllers\\UserController::profile", kind=SymbolKind.METHOD,
                   file="app/UserController.php", line=21, parent_id="cls1")
    db.upsert_symbols([cls, show, profile])
    db.upsert_files([("app/UserController.php", "php", "php-laravel", None, 200), ("routes/web.php", "php", "php-laravel", None, 20)])

    routes = [
        Route(id="rt1", stack=Stack.PHP_LARAVEL, methods=["GET"], path="/user/{id}", handler_raw="UserController@show",
              handler_symbol_id="m1", location=Location(path="routes/web.php", start_line=6)),
        Route(id="rt2", stack=Stack.PHP_LARAVEL, methods=["GET"], path="/profile", handler_raw="UserController@profile",
              handler_symbol_id="m2", location=Location(path="routes/web.php", start_line=7)),
    ]
    db.upsert_routes(routes)
    edges = [
        FlowEdge(id=edge_id(EdgeKind.ROUTE_DISPATCH, "rt1", "m1", "routes/web.php", 6), kind=EdgeKind.ROUTE_DISPATCH,
                 from_id="rt1", to_id="m1", engine="test", confidence=Confidence.HIGH),
        FlowEdge(id=edge_id(EdgeKind.ROUTE_DISPATCH, "rt2", "m2", "routes/web.php", 7), kind=EdgeKind.ROUTE_DISPATCH,
                 from_id="rt2", to_id="m2", engine="test", confidence=Confidence.HIGH),
    ]
    db.upsert_edges(edges)

    slices = build_slices(db, max_tokens=60_000, max_depth=6)
    assert len(slices) == 1
    assert set(slices[0].root_ids) == {"rt1", "rt2"}
    assert {"m1", "m2"} <= set(slices[0].symbol_ids)


def test_token_budget_truncates_slice(db: CodeIndexDB) -> None:
    cls = _sym("cls1", "Big", "App\\Big", file="app/Big.php")
    handler = _sym("m1", "go", "App\\Big::go", kind=SymbolKind.METHOD, file="app/Big.php", line=5, parent_id="cls1")
    other = _sym("m2", "helper", "App\\Helper::helper", kind=SymbolKind.FUNCTION, file="app/Helper.php", line=1)
    db.upsert_symbols([cls, handler, other])
    db.upsert_files([
        ("app/Big.php", "php", "php-laravel", None, 100),
        ("routes/web.php", "php", "php-laravel", None, 10),
        ("app/Helper.php", "php", "php-laravel", None, 500),
    ])
    route = Route(id="rt1", stack=Stack.PHP_LARAVEL, methods=["GET"], path="/go", handler_raw="Big@go",
                  handler_symbol_id="m1", location=Location(path="routes/web.php", start_line=1))
    db.upsert_routes([route])
    edges = [
        FlowEdge(id=edge_id(EdgeKind.ROUTE_DISPATCH, "rt1", "m1", "routes/web.php", 1), kind=EdgeKind.ROUTE_DISPATCH,
                 from_id="rt1", to_id="m1", engine="test", confidence=Confidence.HIGH),
        FlowEdge(id=edge_id(EdgeKind.CALL, "m1", "m2", "app/Big.php", 5), kind=EdgeKind.CALL, from_id="m1",
                 to_id="m2", engine="test", confidence=Confidence.HIGH),
    ]
    db.upsert_edges(edges)

    slices = build_slices(db, max_tokens=150, max_depth=6)
    sl = slices[0]
    assert sl.truncated is True
    assert "app/Helper.php" not in sl.file_paths


def test_non_web_entry_point_becomes_its_own_slice(db: CodeIndexDB) -> None:
    job = _sym("job1", "SendEmailJob", "App\\Jobs\\SendEmailJob", kind=SymbolKind.JOB, file="app/Jobs/SendEmailJob.php")
    job = job.model_copy(update={"stack": Stack.PHP_LARAVEL})
    db.upsert_symbols([job])
    db.upsert_files([("app/Jobs/SendEmailJob.php", "php", "php-laravel", None, 50)])

    slices = build_slices(db, max_tokens=60_000, max_depth=6)
    assert len(slices) == 1
    assert slices[0].root_ids == ["job1"]


def test_no_routes_no_slices(db: CodeIndexDB) -> None:
    slices = build_slices(db)
    assert slices == []


# ---------------------------------------------------------------- grouping fixes


def test_free_functions_sharing_a_module_file_are_merged_into_one_slice(db: CodeIndexDB) -> None:
    """Distinct free-function route handlers that live in the same
    handler file (and may share a non-class 'module' parent_id, as some JS/TS indexers emit) now group
    into ONE slice — one slice per handler module file — rather than one slice per function. This is the
    change that stops a shared registration file from being pulled whole into dozens of tiny slices;
    only class/controller methods still group by their class's symbol id."""
    module = _sym("mod1", "utils", "utils", kind=SymbolKind.MODULE, file="utils.ts",
                   stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    fn_a = _sym("fnA", "handlerA", "utils.handlerA", kind=SymbolKind.FUNCTION, file="utils.ts", line=5,
                parent_id="mod1", stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    fn_b = _sym("fnB", "handlerB", "utils.handlerB", kind=SymbolKind.FUNCTION, file="utils.ts", line=15,
                parent_id="mod1", stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    db.upsert_symbols([module, fn_a, fn_b])
    db.upsert_files([("utils.ts", "typescript", "js-node", None, 50), ("routes/api.ts", "typescript", "js-node", None, 10)])

    routes = [
        Route(id="rtA", stack=Stack.JS_NODE, methods=["GET"], path="/a", handler_raw="handlerA",
              handler_symbol_id="fnA", location=Location(path="routes/api.ts", start_line=1)),
        Route(id="rtB", stack=Stack.JS_NODE, methods=["GET"], path="/b", handler_raw="handlerB",
              handler_symbol_id="fnB", location=Location(path="routes/api.ts", start_line=2)),
    ]
    db.upsert_routes(routes)

    slices = build_slices(db, max_tokens=60_000, max_depth=6)
    assert len(slices) == 1
    assert set(slices[0].root_ids) == {"rtA", "rtB"}
    assert slices[0].module_route_ids == slices[0].root_ids


def test_routes_sharing_one_free_function_handler_group_together(db: CodeIndexDB) -> None:
    handler = _sym("fn1", "genericHandler", "app.genericHandler", kind=SymbolKind.FUNCTION, file="app.ts",
                    stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    db.upsert_symbols([handler])
    db.upsert_files([("app.ts", "typescript", "js-node", None, 20), ("routes/api.ts", "typescript", "js-node", None, 10)])
    routes = [
        Route(id="rt1", stack=Stack.JS_NODE, methods=["GET"], path="/a", handler_raw="genericHandler",
              handler_symbol_id="fn1", location=Location(path="routes/api.ts", start_line=1)),
        Route(id="rt2", stack=Stack.JS_NODE, methods=["POST"], path="/b", handler_raw="genericHandler",
              handler_symbol_id="fn1", location=Location(path="routes/api.ts", start_line=2)),
    ]
    db.upsert_routes(routes)
    slices = build_slices(db, max_tokens=60_000, max_depth=6)
    assert len(slices) == 1
    assert set(slices[0].root_ids) == {"rt1", "rt2"}


def test_unresolved_handler_routes_grouped_by_path_prefix(db: CodeIndexDB) -> None:
    db.upsert_files([("routes/api.ts", "typescript", "js-node", None, 10)])
    routes = [
        Route(id=f"rt{i}", stack=Stack.JS_NODE, methods=["GET"], path=f"/api/Quantitys/{i}", handler_raw="use(mw)",
              handler_symbol_id=None, location=Location(path="routes/api.ts", start_line=i + 1))
        for i in range(5)
    ]
    db.upsert_routes(routes)
    slices = build_slices(db, max_tokens=60_000, max_depth=6)
    assert len(slices) == 1
    assert slices[0].name == "middleware-only: /api/Quantitys (5 routes)"
    assert set(slices[0].root_ids) == {r.id for r in routes}


def test_oversized_group_is_split_and_not_marked_truncated(db: CodeIndexDB) -> None:
    handler = _sym("fn1", "genericHandler", "app.genericHandler", kind=SymbolKind.FUNCTION, file="app.ts",
                    stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    db.upsert_symbols([handler])
    db.upsert_files([("app.ts", "typescript", "js-node", None, 20), ("routes/api.ts", "typescript", "js-node", None, 10)])
    routes = [
        Route(id=f"rt{i}", stack=Stack.JS_NODE, methods=["GET"], path=f"/x/route/{i:03d}", handler_raw="genericHandler",
              handler_symbol_id="fn1", location=Location(path="routes/api.ts", start_line=i + 1))
        for i in range(30)
    ]
    db.upsert_routes(routes)

    slices = build_slices(db, max_tokens=60_000, max_depth=6, max_routes_per_slice=12)
    assert len(slices) == 3  # 30 routes / 12 per slice, path-ordered chunks (no shared path-prefix grouping since all under '/x')
    assert all(len(s.root_ids) <= 12 for s in slices)
    assert sum(len(s.root_ids) for s in slices) == 30
    assert all(s.truncated is False for s in slices)
    names = sorted(s.name for s in slices)
    assert all("[" in n and "/3]" in n for n in names)
    # no route id appears in more than one slice
    all_roots = [rid for s in slices for rid in s.root_ids]
    assert len(all_roots) == len(set(all_roots))


def test_oversized_group_split_by_path_prefix_first(db: CodeIndexDB) -> None:
    handler = _sym("fn1", "genericHandler", "app.genericHandler", kind=SymbolKind.FUNCTION, file="app.ts",
                    stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    db.upsert_symbols([handler])
    db.upsert_files([("app.ts", "typescript", "js-node", None, 20), ("routes/api.ts", "typescript", "js-node", None, 10)])
    # 8 routes under /api/foo, 8 under /api/bar — both under the per-slice cap individually, so the
    # split should produce 2 prefix-based buckets rather than 2 arbitrary path-ordered chunks.
    routes = [
        Route(id=f"foo{i}", stack=Stack.JS_NODE, methods=["GET"], path=f"/api/foo/{i}", handler_raw="genericHandler",
              handler_symbol_id="fn1", location=Location(path="routes/api.ts", start_line=i + 1))
        for i in range(8)
    ] + [
        Route(id=f"bar{i}", stack=Stack.JS_NODE, methods=["GET"], path=f"/api/bar/{i}", handler_raw="genericHandler",
              handler_symbol_id="fn1", location=Location(path="routes/api.ts", start_line=100 + i))
        for i in range(8)
    ]
    db.upsert_routes(routes)

    slices = build_slices(db, max_tokens=60_000, max_depth=6, max_routes_per_slice=12)
    assert len(slices) == 2
    root_sets = [set(s.root_ids) for s in slices]
    assert {f"foo{i}" for i in range(8)} in root_sets
    assert {f"bar{i}" for i in range(8)} in root_sets


# ---------------------------------------------------------------- IMPORT fallback


def test_import_reference_pulls_in_unresolved_file_at_depth_plus_one(db: CodeIndexDB) -> None:
    handler = _sym("h1", "handler", "routes.a.handler", kind=SymbolKind.FUNCTION, file="routes/a.ts", line=3,
                    stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    helper = _sym("h2", "riskyHelper", "lib.util.riskyHelper", kind=SymbolKind.FUNCTION, file="lib/util.ts", line=2,
                   stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    db.upsert_symbols([handler, helper])
    db.upsert_files([
        ("routes/a.ts", "typescript", "js-node", None, 10), ("lib/util.ts", "typescript", "js-node", None, 20),
        ("routes/index.ts", "typescript", "js-node", None, 5),
    ])
    # an IMPORT reference in routes/a.ts to a relative module that never got a resolved CALL edge
    import_ref = Reference(
        id="imp1", kind=ReferenceKind.IMPORT, from_symbol_id=None, target_name="../lib/util",
        location=Location(path="routes/a.ts", start_line=1),
    )
    db.upsert_references([import_ref])
    sink = TaintNode(id="t-sink", role="sink", sub_kind="sql", location=Location(path="lib/util.ts", start_line=2),
                      symbol_id="h2", snippet="db.query(x)", pattern_id="p", engine="tsapi", confidence=Confidence.HIGH)
    db.upsert_taint_nodes([sink])

    route = Route(id="rt1", stack=Stack.JS_NODE, methods=["GET"], path="/a", handler_raw="handler",
                  handler_symbol_id="h1", location=Location(path="routes/index.ts", start_line=1))
    db.upsert_routes([route])
    db.upsert_edges([FlowEdge(id=edge_id(EdgeKind.ROUTE_DISPATCH, "rt1", "h1", "routes/index.ts", 1),
                               kind=EdgeKind.ROUTE_DISPATCH, from_id="rt1", to_id="h1", engine="test",
                               confidence=Confidence.HIGH)])
    # deliberately NO CALL edge from h1 -> h2 — only the IMPORT reference connects them

    slices = build_slices(db, max_tokens=60_000, max_depth=6)
    assert len(slices) == 1
    sl = slices[0]
    assert "h2" in sl.symbol_ids
    assert "lib/util.ts" in sl.file_paths
    assert "t-sink" in sl.taint_node_ids
    assert sl.depth >= 1


def test_import_reference_resolved_via_target_symbol_id(db: CodeIndexDB) -> None:
    handler = _sym("h1", "handler", "routes.a.handler", kind=SymbolKind.FUNCTION, file="routes/a.ts", line=3,
                    stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    helper = _sym("h2", "riskyHelper", "lib.util.riskyHelper", kind=SymbolKind.FUNCTION, file="lib/util.ts", line=2,
                   stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    db.upsert_symbols([handler, helper])
    db.upsert_files([("routes/a.ts", "typescript", "js-node", None, 10), ("lib/util.ts", "typescript", "js-node", None, 20)])
    # resolver already bound this one (target_symbol_id set) — should also work, not just path-guessing
    import_ref = Reference(
        id="imp1", kind=ReferenceKind.IMPORT, from_symbol_id=None, target_name="whatever-alias",
        target_symbol_id="h2", location=Location(path="routes/a.ts", start_line=1),
    )
    db.upsert_references([import_ref])
    route = Route(id="rt1", stack=Stack.JS_NODE, methods=["GET"], path="/a", handler_raw="handler",
                  handler_symbol_id="h1", location=Location(path="routes/a.ts", start_line=3))
    db.upsert_routes([route])
    db.upsert_edges([FlowEdge(id=edge_id(EdgeKind.ROUTE_DISPATCH, "rt1", "h1", "routes/a.ts", 3),
                               kind=EdgeKind.ROUTE_DISPATCH, from_id="rt1", to_id="h1", engine="test",
                               confidence=Confidence.HIGH)])

    slices = build_slices(db, max_tokens=60_000, max_depth=6)
    assert "h2" in slices[0].symbol_ids


def test_import_of_bare_package_name_is_not_expanded(db: CodeIndexDB) -> None:
    handler = _sym("h1", "handler", "routes.a.handler", kind=SymbolKind.FUNCTION, file="routes/a.ts", line=3,
                    stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    # a file that happens to be named exactly like the npm package — must NOT be pulled in
    decoy = _sym("h2", "decoy", "lodash.decoy", kind=SymbolKind.FUNCTION, file="lodash.ts", line=1,
                  stack=Stack.JS_NODE, language=Language.TYPESCRIPT)
    db.upsert_symbols([handler, decoy])
    db.upsert_files([("routes/a.ts", "typescript", "js-node", None, 10), ("lodash.ts", "typescript", "js-node", None, 10)])
    import_ref = Reference(
        id="imp1", kind=ReferenceKind.IMPORT, from_symbol_id=None, target_name="lodash",
        location=Location(path="routes/a.ts", start_line=1),
    )
    db.upsert_references([import_ref])
    route = Route(id="rt1", stack=Stack.JS_NODE, methods=["GET"], path="/a", handler_raw="handler",
                  handler_symbol_id="h1", location=Location(path="routes/a.ts", start_line=3))
    db.upsert_routes([route])
    db.upsert_edges([FlowEdge(id=edge_id(EdgeKind.ROUTE_DISPATCH, "rt1", "h1", "routes/a.ts", 3),
                               kind=EdgeKind.ROUTE_DISPATCH, from_id="rt1", to_id="h1", engine="test",
                               confidence=Confidence.HIGH)])

    slices = build_slices(db, max_tokens=60_000, max_depth=6)
    assert "h2" not in slices[0].symbol_ids
    assert "lodash.ts" not in slices[0].file_paths


# ---------------------------------------------------------------- module slices, shared_files


def _js_route(id_: str, path: str, handler_id: str | None, line: int, file: str = "server.ts") -> Route:
    return Route(
        id=id_, stack=Stack.JS_NODE, methods=["GET"], path=path, handler_raw=f"h{id_}",
        handler_symbol_id=handler_id, location=Location(path=file, start_line=line),
    )


def _seed_js_modules(db: CodeIndexDB) -> None:
    js = dict(stack=Stack.JS_NODE, language=Language.TYPESCRIPT, kind=SymbolKind.FUNCTION)
    syms = [
        _sym("fa1", "getAddress", "getAddress", file="routes/address.ts", line=5, **js),
        _sym("fa2", "delAddress", "delAddress", file="routes/address.ts", line=20, **js),
        _sym("fb1", "search", "search", file="routes/search.ts", line=3, **js),
        _sym("fc1", "basket", "basket", file="routes/basket.ts", line=3, **js),
        _sym("fd1", "order", "order", file="routes/order.ts", line=3, **js),
    ]
    db.upsert_symbols(syms)
    db.upsert_files([(p, "ts", "js-node", None, 100) for p in
                     ("server.ts", "routes/address.ts", "routes/search.ts", "routes/basket.ts", "routes/order.ts")])
    db.upsert_routes([
        _js_route("r1", "/api/Addresss/:id", "fa1", 10),
        _js_route("r2", "/api/Addresss/:id", "fa2", 11),
        _js_route("r3", "/rest/search", "fb1", 12),
        _js_route("r4", "/rest/basket/:id", "fc1", 13),
        _js_route("r5", "/rest/order", "fd1", 14),
        _js_route("mw1", "/rest/basket/:id", None, 20),   # app.use(..., security.isAuthorized())
    ])


def test_free_function_handlers_group_by_file(db: CodeIndexDB) -> None:
    _seed_js_modules(db)
    slices = build_slices(db)
    address = [s for s in slices if set(s.root_ids) == {"r1", "r2"}]
    assert len(address) == 1, [s.name for s in slices]
    assert address[0].module_route_ids == address[0].root_ids


def test_shared_files_counts_more_than_threshold(db: CodeIndexDB) -> None:
    _seed_js_modules(db)
    slices = build_slices(db, shared_file_threshold=3)
    assert "server.ts" in shared_files(slices, threshold=3)   # in 4 handler slices
    assert "routes/address.ts" not in shared_files(slices, threshold=3)


def test_middleware_only_group_skipped_when_its_file_is_shared(db: CodeIndexDB) -> None:
    _seed_js_modules(db)
    slices = build_slices(db, shared_file_threshold=3)
    assert not any("mw1" in s.root_ids for s in slices)


def test_middleware_only_group_kept_when_its_file_is_not_shared(db: CodeIndexDB) -> None:
    _seed_js_modules(db)
    slices = build_slices(db, shared_file_threshold=10)
    assert any("mw1" in s.root_ids for s in slices)


def test_split_module_chunks_all_carry_full_module_route_list(db: CodeIndexDB) -> None:
    js = dict(stack=Stack.JS_NODE, language=Language.TYPESCRIPT, kind=SymbolKind.FUNCTION)
    db.upsert_symbols([_sym(f"f{i}", f"h{i}", f"h{i}", file="routes/big.ts", line=i * 10 + 1, **js) for i in range(5)])
    db.upsert_files([("server.ts", "ts", "js-node", None, 10), ("routes/big.ts", "ts", "js-node", None, 10)])
    db.upsert_routes([_js_route(f"b{i}", f"/big/x/{i}", f"f{i}", i + 1) for i in range(5)])
    slices = build_slices(db, max_routes_per_slice=2)
    big = [s for s in slices if s.root_ids[0].startswith("b")]
    assert len(big) == 3
    for s in big:
        assert sorted(s.module_route_ids) == [f"b{i}" for i in range(5)]
