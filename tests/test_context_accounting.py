"""context_stats: free offline token accounting — how much an AI scan would send vs how much unique
code there is, before vs after the slice-context redesign, on the same index."""

from __future__ import annotations

from pathlib import Path

from sastrike.contracts.codeindex import EdgeKind, FlowEdge, Route, Symbol, SymbolKind
from sastrike.contracts.finding import Confidence, Location
from sastrike.contracts.index import Language, Stack
from sastrike.eval.context_accounting import context_stats
from sastrike.index.db import CodeIndexDB
from sastrike.index.ids import edge_id
from sastrike.index.slices import build_slices

_POSITIONS = [10, 60, 110, 160, 210, 260]


def _seed_six_modules(tmp_path: Path) -> tuple[CodeIndexDB, Path]:
    """server.ts: 300 filler lines + six app.get(...) registrations. routes/mN.ts (N=1..6): 20 lines
    each, one exported handler function, one route pointing at it. Six file:: route groups -> six
    slices, each one owning one module file and all sharing server.ts."""
    src_root = tmp_path / "src"
    src_root.mkdir()

    server_lines = [f"// filler line {i}" for i in range(1, 301)]
    for i, pos in enumerate(_POSITIONS, start=1):
        server_lines[pos - 1] = f"app.get('/m{i}', m{i}Handler)"
    (src_root / "server.ts").write_text("\n".join(server_lines) + "\n", encoding="utf-8")

    routes_dir = src_root / "routes"
    routes_dir.mkdir()

    db = CodeIndexDB(tmp_path / "index.sqlite")
    stack, lang = Stack.JS_NODE, Language.TYPESCRIPT
    symbols: list[Symbol] = []
    routes: list[Route] = []
    edges: list[FlowEdge] = []
    file_rows = [("server.ts", "typescript", stack.value, None, 300)]

    for i, pos in enumerate(_POSITIONS, start=1):
        mod_path = f"routes/m{i}.ts"
        mod_lines = [f"// m{i} filler {j}" for j in range(1, 21)]
        mod_lines[0] = f"export function m{i}Handler(req, res) {{"
        (routes_dir / f"m{i}.ts").write_text("\n".join(mod_lines) + "\n", encoding="utf-8")
        file_rows.append((mod_path, "typescript", stack.value, None, 20))

        sym_id = f"handler{i}"
        symbols.append(Symbol(
            id=sym_id, stack=stack, language=lang, kind=SymbolKind.FUNCTION, name=f"m{i}Handler",
            qualified_name=f"m{i}Handler", location=Location(path=mod_path, start_line=1, end_line=20),
            parser="treesitter",
        ))
        route_id = f"r{i}"
        routes.append(Route(
            id=route_id, stack=stack, methods=["GET"], path=f"/m{i}", handler_raw=f"m{i}Handler",
            handler_symbol_id=sym_id, location=Location(path="server.ts", start_line=pos),
        ))
        edges.append(FlowEdge(
            id=edge_id(EdgeKind.ROUTE_DISPATCH, route_id, sym_id, "server.ts", pos),
            kind=EdgeKind.ROUTE_DISPATCH, from_id=route_id, to_id=sym_id, engine="test",
            confidence=Confidence.HIGH,
        ))

    db.upsert_symbols(symbols)
    db.upsert_routes(routes)
    db.upsert_edges(edges)
    db.upsert_files(file_rows)

    build_slices(db)
    return db, src_root


def test_redesign_cuts_duplication_on_shared_route_file(tmp_path: Path) -> None:
    # 6 JS handler modules all registered in one 300-line server.ts
    db, src_root = _seed_six_modules(tmp_path)
    before = context_stats(db, src_root, redesign=False)
    after = context_stats(db, src_root, redesign=True)
    assert before["duplication"] > 3
    assert after["duplication"] < before["duplication"]
    assert after["sent_tokens"] < before["sent_tokens"]
    assert dict(before["top_repeated"])["server.ts"] == before["slices"]


def test_global_context_counted_once_vs_per_request(tmp_path: Path) -> None:
    """sent_tokens/duplication count the byte-identical Global
    Security Context once PER SLICE (the raw, per-request figure — it really is re-sent every request).
    sent_tokens_global_once/duplication_global_once instead count that prefix once across the whole run,
    which is the figure the ≤2x duplication target is measured against."""
    db, src_root = _seed_six_modules(tmp_path)

    after = context_stats(db, src_root, redesign=True)
    assert after["global_context_tokens"] > 0  # server.ts's route registrations are security-tagged
    assert after["sent_tokens_global_once"] == after["sent_tokens"] - after["global_context_tokens"] * (after["slices"] - 1)
    assert after["duplication_global_once"] < after["duplication"]

    before = context_stats(db, src_root, redesign=False)
    assert before["global_context_tokens"] == 0
    assert before["sent_tokens_global_once"] == before["sent_tokens"]
    assert before["duplication_global_once"] == before["duplication"]
