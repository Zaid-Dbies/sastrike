"""CodeIndexDB — SQLite persistence for the code index (see contracts/codeindex.py).

One connection per instance, WAL mode. Tables mirror the codeindex.py models: scalar fields become
columns, list/dict fields are stored as JSON text columns. Bulk upserts run inside one explicit
transaction (INSERT OR REPLACE). No hard FOREIGN KEY constraints: entities are written in multiple
phases (indexers, then resolver, then flow/slice builders) so referents frequently do not exist yet
at insert time — enforcing FKs would require insert ordering the builder cannot guarantee.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from sastrike.contracts.codeindex import (
    CoverageEntry,
    CoverageStatus,
    EngineRun,
    FeatureSlice,
    Flow,
    FlowEdge,
    IndexSummary,
    MiddlewareInfo,
    Reference,
    Route,
    Symbol,
    SymbolKind,
    TaintNode,
)
from sastrike.contracts.finding import Location

_ENCLOSING_KINDS = frozenset({SymbolKind.FUNCTION, SymbolKind.METHOD, SymbolKind.CLASS, SymbolKind.CONTROLLER})


def enclosing_symbol(db: Any, path: str, line: int) -> Symbol | None:
    """The innermost function/method/class/controller in `path` whose span covers `line` (the one that
    starts latest), or None. `db` is anything with `symbols(file=...)` (a CodeIndexDB, or a test fake).
    Shared by the Auditor's context builder and the fingerprint recipe (index/fingerprint.py): the
    index, never a model, names the symbol a finding sits in."""
    best: Symbol | None = None
    for s in db.symbols(file=path):
        if s.kind not in _ENCLOSING_KINDS:
            continue
        start = s.location.start_line
        end = s.location.end_line or start
        if start <= line <= end and (best is None or start > best.location.start_line):
            best = s
    return best


SCHEMA = """
CREATE TABLE IF NOT EXISTS symbols (
    id TEXT PRIMARY KEY, stack TEXT, language TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
    qualified_name TEXT NOT NULL, file TEXT NOT NULL, start_line INTEGER NOT NULL, end_line INTEGER,
    start_col INTEGER, end_col INTEGER, loc_symbol TEXT, parent_id TEXT, signature TEXT,
    modifiers_json TEXT NOT NULL, attrs_json TEXT NOT NULL, parser TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_symbols_kind ON symbols(kind);
CREATE INDEX IF NOT EXISTS idx_symbols_file ON symbols(file);
CREATE INDEX IF NOT EXISTS idx_symbols_qn ON symbols(qualified_name);
CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(name);
CREATE INDEX IF NOT EXISTS idx_symbols_parent ON symbols(parent_id);

CREATE TABLE IF NOT EXISTS refs (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, from_symbol_id TEXT, target_name TEXT NOT NULL,
    target_symbol_id TEXT, file TEXT NOT NULL, start_line INTEGER NOT NULL, end_line INTEGER,
    start_col INTEGER, end_col INTEGER, loc_symbol TEXT, args_summary TEXT
);
CREATE INDEX IF NOT EXISTS idx_refs_from ON refs(from_symbol_id);
CREATE INDEX IF NOT EXISTS idx_refs_target_name ON refs(target_name);
CREATE INDEX IF NOT EXISTS idx_refs_target_symbol ON refs(target_symbol_id);
CREATE INDEX IF NOT EXISTS idx_refs_file ON refs(file);
CREATE INDEX IF NOT EXISTS idx_refs_kind ON refs(kind);

CREATE TABLE IF NOT EXISTS routes (
    id TEXT PRIMARY KEY, stack TEXT NOT NULL, methods_json TEXT NOT NULL, path TEXT NOT NULL, name TEXT,
    handler_raw TEXT NOT NULL, handler_symbol_id TEXT, middleware_json TEXT NOT NULL, params_json TEXT NOT NULL,
    route_model_bindings_json TEXT NOT NULL, file TEXT NOT NULL, start_line INTEGER NOT NULL, end_line INTEGER,
    start_col INTEGER, end_col INTEGER, loc_symbol TEXT, group_prefix TEXT, domain TEXT, auth_required INTEGER
);
CREATE INDEX IF NOT EXISTS idx_routes_path ON routes(path);
CREATE INDEX IF NOT EXISTS idx_routes_handler ON routes(handler_symbol_id);

CREATE TABLE IF NOT EXISTS middleware (
    alias TEXT PRIMARY KEY, symbol_id TEXT, category TEXT NOT NULL, is_global INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS taint_nodes (
    id TEXT PRIMARY KEY, role TEXT NOT NULL, sub_kind TEXT NOT NULL, file TEXT NOT NULL,
    start_line INTEGER NOT NULL, end_line INTEGER, start_col INTEGER, end_col INTEGER, loc_symbol TEXT,
    symbol_id TEXT, snippet TEXT NOT NULL, pattern_id TEXT NOT NULL, engine TEXT NOT NULL,
    confidence TEXT NOT NULL, attrs_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_taint_role ON taint_nodes(role);
CREATE INDEX IF NOT EXISTS idx_taint_subkind ON taint_nodes(sub_kind);
CREATE INDEX IF NOT EXISTS idx_taint_file ON taint_nodes(file);
CREATE INDEX IF NOT EXISTS idx_taint_symbol ON taint_nodes(symbol_id);

CREATE TABLE IF NOT EXISTS edges (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, from_id TEXT NOT NULL, to_id TEXT NOT NULL, file TEXT,
    start_line INTEGER, end_line INTEGER, start_col INTEGER, end_col INTEGER, loc_symbol TEXT,
    engine TEXT NOT NULL, confidence TEXT NOT NULL, attrs_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_edges_from ON edges(from_id);
CREATE INDEX IF NOT EXISTS idx_edges_to ON edges(to_id);

CREATE TABLE IF NOT EXISTS flows (
    id TEXT PRIMARY KEY, source_id TEXT NOT NULL, sink_id TEXT NOT NULL, edge_ids_json TEXT NOT NULL,
    engine TEXT NOT NULL, complete INTEGER NOT NULL, sanitized_by_json TEXT NOT NULL, confidence TEXT NOT NULL,
    notes TEXT, slice_id TEXT, file TEXT
);
CREATE INDEX IF NOT EXISTS idx_flows_source ON flows(source_id);
CREATE INDEX IF NOT EXISTS idx_flows_sink ON flows(sink_id);
CREATE INDEX IF NOT EXISTS idx_flows_slice ON flows(slice_id);

CREATE TABLE IF NOT EXISTS slices (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, stack TEXT NOT NULL, root_ids_json TEXT NOT NULL,
    symbol_ids_json TEXT NOT NULL, file_paths_json TEXT NOT NULL, taint_node_ids_json TEXT NOT NULL,
    flow_ids_json TEXT NOT NULL, est_tokens INTEGER NOT NULL, depth INTEGER NOT NULL, truncated INTEGER NOT NULL,
    module_route_ids_json TEXT
);

CREATE TABLE IF NOT EXISTS coverage (
    path TEXT PRIMARY KEY, language TEXT NOT NULL, stack TEXT, status TEXT NOT NULL, parser TEXT,
    engines_run_json TEXT NOT NULL, slice_ids_json TEXT NOT NULL, reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_coverage_status ON coverage(status);

CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY, language TEXT NOT NULL, stack TEXT, digest TEXT, tokens INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS engine_runs (
    rowid_pk INTEGER PRIMARY KEY AUTOINCREMENT, engine TEXT NOT NULL, version TEXT, stack TEXT,
    started_at TEXT NOT NULL, finished_at TEXT, exit_code INTEGER, files_in_scope INTEGER NOT NULL,
    findings INTEGER NOT NULL, output_path TEXT, error TEXT, sandbox TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def _dumps(v: Any) -> str:
    return json.dumps(v, default=str)


def _loads(s: str | None) -> Any:
    if s is None:
        return None
    return json.loads(s)


def _loc_cols(loc: Location | None) -> tuple[Any, ...]:
    if loc is None:
        return (None, None, None, None, None, None)
    return (loc.path, loc.start_line, loc.end_line, loc.start_col, loc.end_col, loc.symbol)


def _loc_from_row(row: sqlite3.Row, *, required: bool = True) -> Location | None:
    if row["file"] is None:
        if required:
            raise ValueError("row missing location")
        return None
    return Location(
        path=row["file"],
        start_line=row["start_line"],
        end_line=row["end_line"],
        start_col=row["start_col"],
        end_col=row["end_col"],
        symbol=row["loc_symbol"],
    )


class CodeIndexDB:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.init_schema()

    def close(self) -> None:
        self.conn.close()

    def init_schema(self) -> None:
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(slices)").fetchall()}
        if "module_route_ids_json" not in cols:
            with self.conn:
                self.conn.execute("ALTER TABLE slices ADD COLUMN module_route_ids_json TEXT")

    def reset(self) -> None:
        tables = [
            "symbols", "refs", "routes", "middleware", "taint_nodes", "edges", "flows", "slices",
            "coverage", "files", "engine_runs",
        ]
        with self.conn:
            for t in tables:
                self.conn.execute(f"DELETE FROM {t}")

    # ---------------------------------------------------------------- upserts

    def upsert_symbols(self, items: list[Symbol]) -> None:
        rows = []
        for s in items:
            rows.append((
                s.id, s.stack.value if s.stack else None, s.language.value, s.kind.value, s.name, s.qualified_name,
                *_loc_cols(s.location), s.parent_id, s.signature, _dumps(s.modifiers), _dumps(s.attrs), s.parser,
            ))
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO symbols (id, stack, language, kind, name, qualified_name, file, "
                "start_line, end_line, start_col, end_col, loc_symbol, parent_id, signature, modifiers_json, "
                "attrs_json, parser) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows,
            )

    def upsert_references(self, items: list[Reference]) -> None:
        rows = []
        for r in items:
            rows.append((
                r.id, r.kind.value, r.from_symbol_id, r.target_name, r.target_symbol_id,
                *_loc_cols(r.location), r.args_summary,
            ))
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO refs (id, kind, from_symbol_id, target_name, target_symbol_id, file, "
                "start_line, end_line, start_col, end_col, loc_symbol, args_summary) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )

    def upsert_routes(self, items: list[Route]) -> None:
        rows = []
        for r in items:
            rows.append((
                r.id, r.stack.value, _dumps(r.methods), r.path, r.name, r.handler_raw, r.handler_symbol_id,
                _dumps(r.middleware), _dumps(r.params), _dumps(r.route_model_bindings),
                *_loc_cols(r.location), r.group_prefix, r.domain,
                None if r.auth_required is None else int(r.auth_required),
            ))
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO routes (id, stack, methods_json, path, name, handler_raw, "
                "handler_symbol_id, middleware_json, params_json, route_model_bindings_json, file, start_line, "
                "end_line, start_col, end_col, loc_symbol, group_prefix, domain, auth_required) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows,
            )

    def upsert_middleware(self, items: list[MiddlewareInfo]) -> None:
        rows = [(m.alias, m.symbol_id, m.category, int(m.global_)) for m in items]
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO middleware (alias, symbol_id, category, is_global) VALUES (?,?,?,?)", rows,
            )

    def upsert_taint_nodes(self, items: list[TaintNode]) -> None:
        rows = []
        for t in items:
            rows.append((
                t.id, t.role, t.sub_kind, *_loc_cols(t.location), t.symbol_id, t.snippet, t.pattern_id,
                str(t.engine), t.confidence.value, _dumps(t.attrs),
            ))
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO taint_nodes (id, role, sub_kind, file, start_line, end_line, start_col, "
                "end_col, loc_symbol, symbol_id, snippet, pattern_id, engine, confidence, attrs_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows,
            )

    def upsert_edges(self, items: list[FlowEdge]) -> None:
        rows = []
        for e in items:
            rows.append((
                e.id, e.kind.value, e.from_id, e.to_id, *_loc_cols(e.location), str(e.engine),
                e.confidence.value, _dumps(e.attrs),
            ))
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO edges (id, kind, from_id, to_id, file, start_line, end_line, start_col, "
                "end_col, loc_symbol, engine, confidence, attrs_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows,
            )

    def upsert_flows(self, items: list[Flow]) -> None:
        rows = []
        for f in items:
            file = None
            src = self.taint_node(f.source_id)
            if src is not None:
                file = src.location.path
            rows.append((
                f.id, f.source_id, f.sink_id, _dumps(f.edge_ids), str(f.engine), int(f.complete),
                _dumps(f.sanitized_by), f.confidence.value, f.notes, f.slice_id, file,
            ))
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO flows (id, source_id, sink_id, edge_ids_json, engine, complete, "
                "sanitized_by_json, confidence, notes, slice_id, file) VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows,
            )

    def upsert_slices(self, items: list[FeatureSlice]) -> None:
        rows = []
        for s in items:
            rows.append((
                s.id, s.name, s.stack.value, _dumps(s.root_ids), _dumps(s.symbol_ids), _dumps(s.file_paths),
                _dumps(s.taint_node_ids), _dumps(s.flow_ids), s.est_tokens, s.depth, int(s.truncated),
                _dumps(s.module_route_ids),
            ))
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO slices (id, name, stack, root_ids_json, symbol_ids_json, "
                "file_paths_json, taint_node_ids_json, flow_ids_json, est_tokens, depth, truncated, "
                "module_route_ids_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows,
            )

    def upsert_coverage(self, items: list[CoverageEntry]) -> None:
        rows = []
        for c in items:
            rows.append((
                c.path, c.language.value, c.stack.value if c.stack else None, c.status.value, c.parser,
                _dumps(c.engines_run), _dumps(c.slice_ids), c.reason,
            ))
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO coverage (path, language, stack, status, parser, engines_run_json, "
                "slice_ids_json, reason) VALUES (?,?,?,?,?,?,?,?)", rows,
            )

    def upsert_files(self, rows_in: Iterable[tuple[str, str, str | None, str | None, int]]) -> None:
        """rows_in: iterable of (path, language, stack, digest, tokens)."""
        rows = list(rows_in)
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO files (path, language, stack, digest, tokens) VALUES (?,?,?,?,?)", rows,
            )

    def set_meta(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))

    def get_meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def record_engine_run(self, run: EngineRun) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO engine_runs (engine, version, stack, started_at, finished_at, exit_code, "
                "files_in_scope, findings, output_path, error, sandbox) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    str(run.engine), run.version, run.stack.value if run.stack else None,
                    run.started_at.isoformat(), run.finished_at.isoformat() if run.finished_at else None,
                    run.exit_code, run.files_in_scope, run.findings, run.output_path, run.error, run.sandbox,
                ),
            )

    # ---------------------------------------------------------------- reads

    def _symbol_from_row(self, row: sqlite3.Row) -> Symbol:
        from sastrike.contracts.index import Language, Stack

        return Symbol(
            id=row["id"], stack=Stack(row["stack"]) if row["stack"] else None, language=Language(row["language"]),
            kind=row["kind"], name=row["name"], qualified_name=row["qualified_name"], location=_loc_from_row(row),
            parent_id=row["parent_id"], signature=row["signature"], modifiers=_loads(row["modifiers_json"]) or [],
            attrs=_loads(row["attrs_json"]) or {}, parser=row["parser"],
        )

    def symbols(self, *, kind: str | None = None, file: str | None = None, name_like: str | None = None,
                stack: str | None = None) -> list[Symbol]:
        q = "SELECT * FROM symbols WHERE 1=1"
        args: list[Any] = []
        if kind is not None:
            q += " AND kind = ?"
            args.append(str(kind))
        if file is not None:
            q += " AND file = ?"
            args.append(file)
        if name_like is not None:
            q += " AND (name LIKE ? OR qualified_name LIKE ?)"
            args.append(f"%{name_like}%")
            args.append(f"%{name_like}%")
        if stack is not None:
            q += " AND stack = ?"
            args.append(str(stack))
        rows = self.conn.execute(q, args).fetchall()
        return [self._symbol_from_row(r) for r in rows]

    def symbol(self, id_: str) -> Symbol | None:
        row = self.conn.execute("SELECT * FROM symbols WHERE id = ?", (id_,)).fetchone()
        return self._symbol_from_row(row) if row else None

    def symbol_by_qualified_name(self, qn: str, stack: str | None = None) -> Symbol | None:
        q = "SELECT * FROM symbols WHERE qualified_name = ?"
        args: list[Any] = [qn]
        if stack is not None:
            q += " AND stack = ?"
            args.append(str(stack))
        row = self.conn.execute(q, args).fetchone()
        return self._symbol_from_row(row) if row else None

    def _ref_from_row(self, row: sqlite3.Row) -> Reference:
        return Reference(
            id=row["id"], kind=row["kind"], from_symbol_id=row["from_symbol_id"], target_name=row["target_name"],
            target_symbol_id=row["target_symbol_id"], location=_loc_from_row(row), args_summary=row["args_summary"],
        )

    def references_from(self, symbol_id: str) -> list[Reference]:
        rows = self.conn.execute("SELECT * FROM refs WHERE from_symbol_id = ?", (symbol_id,)).fetchall()
        return [self._ref_from_row(r) for r in rows]

    def references_to(self, *, target_name: str | None = None, target_symbol_id: str | None = None) -> list[Reference]:
        q = "SELECT * FROM refs WHERE 1=1"
        args: list[Any] = []
        if target_name is not None:
            q += " AND target_name = ?"
            args.append(target_name)
        if target_symbol_id is not None:
            q += " AND target_symbol_id = ?"
            args.append(target_symbol_id)
        rows = self.conn.execute(q, args).fetchall()
        return [self._ref_from_row(r) for r in rows]

    def all_references(self) -> list[Reference]:
        rows = self.conn.execute("SELECT * FROM refs").fetchall()
        return [self._ref_from_row(r) for r in rows]

    def _route_from_row(self, row: sqlite3.Row) -> Route:
        from sastrike.contracts.index import Stack

        return Route(
            id=row["id"], stack=Stack(row["stack"]), methods=_loads(row["methods_json"]) or [], path=row["path"],
            name=row["name"], handler_raw=row["handler_raw"], handler_symbol_id=row["handler_symbol_id"],
            middleware=_loads(row["middleware_json"]) or [], params=_loads(row["params_json"]) or [],
            route_model_bindings=_loads(row["route_model_bindings_json"]) or {}, location=_loc_from_row(row),
            group_prefix=row["group_prefix"], domain=row["domain"],
            auth_required=None if row["auth_required"] is None else bool(row["auth_required"]),
        )

    def routes(self, *, stack: str | None = None, path_like: str | None = None, method: str | None = None) -> list[Route]:
        q = "SELECT * FROM routes WHERE 1=1"
        args: list[Any] = []
        if stack is not None:
            q += " AND stack = ?"
            args.append(str(stack))
        if path_like is not None:
            q += " AND path LIKE ?"
            args.append(f"%{path_like}%")
        rows = self.conn.execute(q, args).fetchall()
        out = [self._route_from_row(r) for r in rows]
        if method is not None:
            out = [r for r in out if method.upper() in (m.upper() for m in r.methods) or "ANY" in r.methods]
        return out

    def route(self, id_: str) -> Route | None:
        row = self.conn.execute("SELECT * FROM routes WHERE id = ?", (id_,)).fetchone()
        return self._route_from_row(row) if row else None

    def middleware_list(self) -> list[MiddlewareInfo]:
        rows = self.conn.execute("SELECT * FROM middleware").fetchall()
        return [MiddlewareInfo(alias=r["alias"], symbol_id=r["symbol_id"], category=r["category"],
                                **{"global": bool(r["is_global"])}) for r in rows]

    def _taint_from_row(self, row: sqlite3.Row) -> TaintNode:
        return TaintNode(
            id=row["id"], role=row["role"], sub_kind=row["sub_kind"], location=_loc_from_row(row),
            symbol_id=row["symbol_id"], snippet=row["snippet"], pattern_id=row["pattern_id"], engine=row["engine"],
            confidence=row["confidence"], attrs=_loads(row["attrs_json"]) or {},
        )

    def taint_nodes(self, *, role: str | None = None, sub_kind: str | None = None, file: str | None = None,
                     symbol_id: str | None = None) -> list[TaintNode]:
        q = "SELECT * FROM taint_nodes WHERE 1=1"
        args: list[Any] = []
        if role is not None:
            q += " AND role = ?"
            args.append(role)
        if sub_kind is not None:
            q += " AND sub_kind = ?"
            args.append(sub_kind)
        if file is not None:
            q += " AND file = ?"
            args.append(file)
        if symbol_id is not None:
            q += " AND symbol_id = ?"
            args.append(symbol_id)
        rows = self.conn.execute(q, args).fetchall()
        return [self._taint_from_row(r) for r in rows]

    def taint_node(self, id_: str) -> TaintNode | None:
        row = self.conn.execute("SELECT * FROM taint_nodes WHERE id = ?", (id_,)).fetchone()
        return self._taint_from_row(row) if row else None

    def _edge_from_row(self, row: sqlite3.Row) -> FlowEdge:
        return FlowEdge(
            id=row["id"], kind=row["kind"], from_id=row["from_id"], to_id=row["to_id"],
            location=_loc_from_row(row, required=False), engine=row["engine"], confidence=row["confidence"],
            attrs=_loads(row["attrs_json"]) or {},
        )

    def edges_from(self, id_: str) -> list[FlowEdge]:
        rows = self.conn.execute("SELECT * FROM edges WHERE from_id = ?", (id_,)).fetchall()
        return [self._edge_from_row(r) for r in rows]

    def edges_to(self, id_: str) -> list[FlowEdge]:
        rows = self.conn.execute("SELECT * FROM edges WHERE to_id = ?", (id_,)).fetchall()
        return [self._edge_from_row(r) for r in rows]

    def all_edges(self) -> list[FlowEdge]:
        rows = self.conn.execute("SELECT * FROM edges").fetchall()
        return [self._edge_from_row(r) for r in rows]

    def _flow_from_row(self, row: sqlite3.Row) -> Flow:
        return Flow(
            id=row["id"], source_id=row["source_id"], sink_id=row["sink_id"],
            edge_ids=_loads(row["edge_ids_json"]) or [], engine=row["engine"], complete=bool(row["complete"]),
            sanitized_by=_loads(row["sanitized_by_json"]) or [], confidence=row["confidence"], notes=row["notes"],
            slice_id=row["slice_id"],
        )

    def flows(self, *, source_id: str | None = None, sink_id: str | None = None, complete: bool | None = None,
              slice_id: str | None = None, file: str | None = None) -> list[Flow]:
        q = "SELECT * FROM flows WHERE 1=1"
        args: list[Any] = []
        if source_id is not None:
            q += " AND source_id = ?"
            args.append(source_id)
        if sink_id is not None:
            q += " AND sink_id = ?"
            args.append(sink_id)
        if complete is not None:
            q += " AND complete = ?"
            args.append(int(complete))
        if slice_id is not None:
            q += " AND slice_id = ?"
            args.append(slice_id)
        if file is not None:
            q += " AND file = ?"
            args.append(file)
        rows = self.conn.execute(q, args).fetchall()
        return [self._flow_from_row(r) for r in rows]

    def reaches(self, source_id: str, sink_id: str, max_depth: int = 12) -> list[list[FlowEdge]]:
        """All simple paths (DFS, visited-per-path) from source_id to sink_id over the edge graph,
        capped at max_depth hops and 20 returned paths."""
        edges = self.all_edges()
        by_from: dict[str, list[FlowEdge]] = {}
        for e in edges:
            by_from.setdefault(e.from_id, []).append(e)

        results: list[list[FlowEdge]] = []

        def dfs(node: str, visited: set[str], path: list[FlowEdge]) -> None:
            if len(results) >= 20:
                return
            if node == sink_id and path:
                results.append(list(path))
                return
            if len(path) >= max_depth:
                return
            for e in by_from.get(node, []):
                if e.to_id in visited:
                    continue
                path.append(e)
                visited.add(e.to_id)
                dfs(e.to_id, visited, path)
                visited.discard(e.to_id)
                path.pop()
                if len(results) >= 20:
                    return

        dfs(source_id, {source_id}, [])
        return results

    def _slice_from_row(self, row: sqlite3.Row) -> FeatureSlice:
        from sastrike.contracts.index import Stack

        root_ids = _loads(row["root_ids_json"]) or []
        module_route_ids = (
            _loads(row["module_route_ids_json"])
            if "module_route_ids_json" in row.keys() and row["module_route_ids_json"]
            else root_ids
        )
        return FeatureSlice(
            id=row["id"], name=row["name"], stack=Stack(row["stack"]), root_ids=root_ids,
            module_route_ids=module_route_ids,
            symbol_ids=_loads(row["symbol_ids_json"]) or [], file_paths=_loads(row["file_paths_json"]) or [],
            taint_node_ids=_loads(row["taint_node_ids_json"]) or [], flow_ids=_loads(row["flow_ids_json"]) or [],
            est_tokens=row["est_tokens"], depth=row["depth"], truncated=bool(row["truncated"]),
        )

    def slices(self, *, stack: str | None = None) -> list[FeatureSlice]:
        q = "SELECT * FROM slices WHERE 1=1"
        args: list[Any] = []
        if stack is not None:
            q += " AND stack = ?"
            args.append(str(stack))
        rows = self.conn.execute(q, args).fetchall()
        return [self._slice_from_row(r) for r in rows]

    def slice(self, id_: str) -> FeatureSlice | None:
        row = self.conn.execute("SELECT * FROM slices WHERE id = ?", (id_,)).fetchone()
        return self._slice_from_row(row) if row else None

    def file_context(self, path: str) -> dict[str, Any]:
        """Per-file orientation: symbols, routes, taint nodes, edges touching, slice ids."""
        symbols = self.symbols(file=path)
        symbol_ids = {s.id for s in symbols}
        routes = [r for r in self.routes() if r.location.path == path]
        taint_nodes = self.taint_nodes(file=path)
        taint_ids = {t.id for t in taint_nodes}
        touch_ids = symbol_ids | taint_ids | {r.id for r in routes}
        edges = [e for e in self.all_edges() if e.from_id in touch_ids or e.to_id in touch_ids]
        slice_ids: set[str] = set()
        for s in self.slices():
            if path in s.file_paths:
                slice_ids.add(s.id)
        return {
            "path": path,
            "symbols": symbols,
            "routes": routes,
            "taint_nodes": taint_nodes,
            "edges": edges,
            "slice_ids": sorted(slice_ids),
        }

    def _coverage_from_row(self, row: sqlite3.Row) -> CoverageEntry:
        from sastrike.contracts.index import Language, Stack

        return CoverageEntry(
            path=row["path"], language=Language(row["language"]),
            stack=Stack(row["stack"]) if row["stack"] else None, status=row["status"], parser=row["parser"],
            engines_run=_loads(row["engines_run_json"]) or [], slice_ids=_loads(row["slice_ids_json"]) or [],
            reason=row["reason"],
        )

    def coverage(self, *, status: str | None = None) -> list[CoverageEntry]:
        q = "SELECT * FROM coverage WHERE 1=1"
        args: list[Any] = []
        if status is not None:
            q += " AND status = ?"
            args.append(str(status))
        rows = self.conn.execute(q, args).fetchall()
        return [self._coverage_from_row(r) for r in rows]

    def file_tokens(self, path: str) -> int:
        row = self.conn.execute("SELECT tokens FROM files WHERE path = ?", (path,)).fetchone()
        return int(row["tokens"]) if row else 0

    def all_files(self) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM files").fetchall()

    def engine_runs(self) -> list[EngineRun]:
        rows = self.conn.execute("SELECT * FROM engine_runs ORDER BY rowid_pk").fetchall()
        out = []
        for r in rows:
            from sastrike.contracts.index import Stack

            out.append(EngineRun(
                engine=r["engine"], version=r["version"], stack=Stack(r["stack"]) if r["stack"] else None,
                started_at=datetime.fromisoformat(r["started_at"]),
                finished_at=datetime.fromisoformat(r["finished_at"]) if r["finished_at"] else None,
                exit_code=r["exit_code"], files_in_scope=r["files_in_scope"], findings=r["findings"],
                output_path=r["output_path"], error=r["error"], sandbox=r["sandbox"],
            ))
        return out

    def summary(self) -> IndexSummary:
        from datetime import UTC

        stacks_rows = self.conn.execute("SELECT DISTINCT stack FROM files WHERE stack IS NOT NULL").fetchall()
        from sastrike.contracts.index import Stack

        stacks = [Stack(r["stack"]) for r in stacks_rows]
        files_indexed = self.conn.execute("SELECT COUNT(*) c FROM files").fetchone()["c"]
        symbols = self.conn.execute("SELECT COUNT(*) c FROM symbols").fetchone()["c"]
        references = self.conn.execute("SELECT COUNT(*) c FROM refs").fetchone()["c"]
        routes = self.conn.execute("SELECT COUNT(*) c FROM routes").fetchone()["c"]
        taint_sources = self.conn.execute("SELECT COUNT(*) c FROM taint_nodes WHERE role='source'").fetchone()["c"]
        taint_sinks = self.conn.execute("SELECT COUNT(*) c FROM taint_nodes WHERE role='sink'").fetchone()["c"]
        flows_complete = self.conn.execute("SELECT COUNT(*) c FROM flows WHERE complete=1").fetchone()["c"]
        flows_partial = self.conn.execute("SELECT COUNT(*) c FROM flows WHERE complete=0").fetchone()["c"]
        n_slices = self.conn.execute("SELECT COUNT(*) c FROM slices").fetchone()["c"]
        cov_rows = self.conn.execute("SELECT status, COUNT(*) c FROM coverage GROUP BY status").fetchall()
        coverage_by_status = {r["status"]: r["c"] for r in cov_rows}
        for st in CoverageStatus:
            coverage_by_status.setdefault(st.value, 0)

        return IndexSummary(
            target_root=self.get_meta("target_root") or "",
            built_at=datetime.now(UTC),
            stacks=stacks,
            files_indexed=files_indexed,
            symbols=symbols,
            references=references,
            routes=routes,
            taint_sources=taint_sources,
            taint_sinks=taint_sinks,
            flows_complete=flows_complete,
            flows_partial=flows_partial,
            slices=n_slices,
            engine_runs=self.engine_runs(),
            coverage_by_status=coverage_by_status,
        )
