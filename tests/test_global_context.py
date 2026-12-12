from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.agents.global_context import (
    build_global_security_context,
    render_extract,
    security_lines,
)
from sastrike.contracts.codeindex import (
    FeatureSlice,
    MiddlewareInfo,
    Reference,
    ReferenceKind,
    Route,
    Symbol,
    SymbolKind,
    TaintNode,
)
from sastrike.contracts.finding import Confidence, Engine, Location
from sastrike.contracts.index import Language, Stack
from sastrike.index.db import CodeIndexDB

SERVER = [f"line {i}" for i in range(1, 61)]
SERVER[9] = "app.get('/rest/basket/:id', basket.get())"                 # 10: route
SERVER[19] = "app.use('/rest/basket/:id', security.isAuthorized())"     # 20: middleware-only route
SERVER[29] = "  if (!checkOwner(req)) return res.status(403)"           # 30: guard
SERVER[39] = "function checkOwner(req) {"                               # 40..42: callee def
SERVER[40] = "  return req.user.id === req.params.id"
SERVER[41] = "}"
SERVER[49] = "function ownerMw(req, res, next) {"                       # 50..52: middleware-only def,
SERVER[50] = "  next()"                                                 # not referenced by any CALL
SERVER[51] = "}"


@pytest.fixture
def seeded(tmp_path: Path):
    root = tmp_path / "redacted"
    root.mkdir()
    (root / "server.ts").write_text("\n".join(SERVER) + "\n")
    db = CodeIndexDB(tmp_path / "index.sqlite")
    st, lang = Stack.JS_NODE, Language.TYPESCRIPT
    db.upsert_symbols([
        Symbol(id="guardfn", stack=st, language=lang, kind=SymbolKind.FUNCTION, name="handler",
               qualified_name="handler", location=Location(path="server.ts", start_line=28, end_line=32), parser="t"),
        Symbol(id="checkOwner", stack=st, language=lang, kind=SymbolKind.FUNCTION, name="checkOwner",
               qualified_name="checkOwner", location=Location(path="server.ts", start_line=40, end_line=42), parser="t"),
        Symbol(id="ownerMw", stack=st, language=lang, kind=SymbolKind.FUNCTION, name="ownerMw",
               qualified_name="ownerMw", location=Location(path="server.ts", start_line=50, end_line=52), parser="t"),
    ])
    db.upsert_routes([
        Route(id="r1", stack=st, methods=["GET"], path="/rest/basket/:id", handler_raw="basket.get()",
              location=Location(path="server.ts", start_line=10)),
        Route(id="mw", stack=st, methods=["ANY"], path="/rest/basket/:id", handler_raw="security.isAuthorized()",
              location=Location(path="server.ts", start_line=20)),
    ])
    db.upsert_taint_nodes([TaintNode(
        id="g1", role="guard", sub_kind="authz_check", location=Location(path="server.ts", start_line=30),
        symbol_id="guardfn", snippet=SERVER[29], pattern_id="test.guard", engine=Engine.INDEX_HEURISTIC,
        confidence=Confidence.HIGH,
    )])
    db.upsert_references([Reference(
        id="ref1", kind=ReferenceKind.CALL, from_symbol_id="guardfn", target_name="checkOwner",
        target_symbol_id="checkOwner", location=Location(path="server.ts", start_line=30),
    )])
    slices = [FeatureSlice(id=f"s{i}", name=f"s{i}", stack=st, root_ids=[f"x{i}"], symbol_ids=[],
                           file_paths=["server.ts", f"routes/m{i}.ts"], taint_node_ids=[], flow_ids=[],
                           est_tokens=0, depth=0) for i in range(5)]
    yield db, slices, root
    db.close()


def test_security_lines_from_index_tags_not_keywords(seeded) -> None:
    db, _, _ = seeded
    lines = security_lines(db, "server.ts")
    assert {10, 20, 30} <= lines          # route, middleware-only route, guard
    assert {40, 41, 42} <= lines          # same-file callee of a guard line
    assert 5 not in lines


def test_render_extract_keeps_real_numbers_and_marks_omissions() -> None:
    text = render_extract("server.ts", SERVER, {10, 11, 20})
    assert text.splitlines()[0] == "EXTRACT  file: server.ts  original_lines: 60  included_lines: 3"
    assert "included_ranges: [[10, 11], [20, 20]]" in text
    assert "10| app.get('/rest/basket/:id', basket.get())" in text
    assert "…lines 12–19 omitted…" in text


def test_global_context_is_deterministic_and_covers_middleware_line(seeded) -> None:
    db, slices, root = seeded
    a = build_global_security_context(db, slices, root, threshold=3)
    b = build_global_security_context(db, list(reversed(slices)), root, threshold=3)
    assert a.text == b.text and a.text
    assert "20| app.use('/rest/basket/:id', security.isAuthorized())" in a.text
    assert a.files == ["server.ts"]


def test_global_context_empty_when_nothing_shared(seeded) -> None:
    db, slices, root = seeded
    ctx = build_global_security_context(db, slices[:2], root, threshold=3)
    assert ctx.text == "" and ctx.files == [] and ctx.tokens == 0


def test_middleware_symbol_definition_included(seeded) -> None:
    # `checkOwner` is already pulled in via the CALL-reference rule, so it proves
    # nothing about the middleware rule specifically. Use a separate symbol (`ownerMw`) that is NOT
    # referenced by any call, so this test fails without the MiddlewareInfo-driven rule.
    db, slices, root = seeded
    assert 50 not in security_lines(db, "server.ts")
    db.upsert_middleware([MiddlewareInfo(alias="owner", symbol_id="ownerMw", category="authorization")])
    assert {50, 51, 52} <= security_lines(db, "server.ts")
