"""Shared dump.jsonl -> contract-object parsing, used by both php_parser.py (the indexer) and
laravel.py (which re-reads the SAME dump.jsonl for Laravel-specific semantics: it reads what
php_parser produced rather than querying the DB). Kept in one place
so the (file, qualified_name) -> symbol_id resolution logic has a single implementation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from sastrike.contracts.codeindex import (
    CoverageEntry,
    CoverageStatus,
    MiddlewareInfo,
    Reference,
    ReferenceKind,
    Route,
    Symbol,
    SymbolKind,
    TaintNode,
)
from sastrike.contracts.finding import Confidence, Location
from sastrike.contracts.index import Language, Stack
from sastrike.index import ids
from sastrike.logging import get_logger

log = get_logger(__name__)

PARSER_NAME = "php-parser"

_SYMBOL_KIND_MAP: dict[str, SymbolKind] = {
    "namespace": SymbolKind.NAMESPACE,
    "class": SymbolKind.CLASS,
    "interface": SymbolKind.INTERFACE,
    "trait": SymbolKind.TRAIT,
    "function": SymbolKind.FUNCTION,
    "method": SymbolKind.METHOD,
    "property": SymbolKind.PROPERTY,
    "constant": SymbolKind.CONSTANT,
    "model": SymbolKind.MODEL,
    "controller": SymbolKind.CONTROLLER,
    "form_request": SymbolKind.FORM_REQUEST,
    "middleware": SymbolKind.MIDDLEWARE,
    "job": SymbolKind.JOB,
    "listener": SymbolKind.LISTENER,
    "command": SymbolKind.COMMAND,
    "policy": SymbolKind.POLICY,
}

_REF_KIND_MAP: dict[str, ReferenceKind] = {
    "call": ReferenceKind.CALL,
    "new": ReferenceKind.NEW,
    "import": ReferenceKind.IMPORT,
    "extends": ReferenceKind.EXTENDS,
    "implements": ReferenceKind.IMPLEMENTS,
    "uses_trait": ReferenceKind.USES_TRAIT,
    "static_access": ReferenceKind.STATIC_ACCESS,
    "renders_view": ReferenceKind.RENDERS_VIEW,
    "dispatches": ReferenceKind.DISPATCHES,
}


@dataclass(frozen=True)
class RouteFileGroup:
    """What a Laravel 11+ bootstrap/app.php `->withRouting(web: ..., api: ...)` wraps one whole
    route file in."""

    route_file: str  # path in the target, e.g. 'routes/api.php' or 'backend/routes/api.php'
    prefix: str | None  # URL prefix without surrounding slashes; None when it is not a literal string
    middleware: tuple[str, ...] = ()


@dataclass
class DumpParse:
    symbols: list[Symbol] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)
    taint_nodes: list[TaintNode] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    middleware: list[MiddlewareInfo] = field(default_factory=list)
    coverage: list[CoverageEntry] = field(default_factory=list)
    errors: int = 0
    files_seen: int = 0
    # (file, qualified_name) -> symbol_id ; used to resolve refs/taint "enclosing symbol" hints.
    qn_index: dict[tuple[str, str], str] = field(default_factory=dict)
    # (file, qualified_name) -> the raw dump.php attrs dict, for Laravel-specific semantics.
    symbol_meta: dict[tuple[str, str], dict] = field(default_factory=dict)
    # route id -> the controller namespace its enclosing Route::namespace()/group(['namespace' => ..])
    # groups apply (relative to whatever RouteServiceProvider applies to the whole file). Only
    # routes inside such a group have an entry.
    route_namespace: dict[str, str] = field(default_factory=dict)
    route_file_groups: list[RouteFileGroup] = field(default_factory=list)
    # reference id -> the text of a call's arguments after the first (Reference.args_summary is the
    # first argument only). Only calls with more than one argument have an entry.
    more_arguments: dict[str, str] = field(default_factory=dict)


def parse_dump_jsonl(
    path: Path,
    *,
    file_stack: dict[str, Stack | None],
    primary_stack: Stack,
) -> DumpParse:
    """Stream-parse dump.jsonl into contract objects. Never raises: malformed lines are skipped
    and logged; a missing file yields an empty DumpParse."""
    out = DumpParse()
    if not path.is_file():
        log.warning("php.dump_reader.missing_file", path=str(path))
        return out

    seen_files: set[str] = set()
    with path.open(encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                log.warning("php.dump_reader.bad_json", line=lineno)
                continue

            t = rec.get("t")
            file_path = rec.get("file")
            if file_path:
                seen_files.add(file_path)
            stack = file_stack.get(file_path, primary_stack) or primary_stack

            if t == "symbol":
                _handle_symbol(rec, stack, out)
            elif t == "ref":
                _handle_ref(rec, stack, out)
            elif t == "taint":
                _handle_taint(rec, stack, out)
            elif t == "route":
                _handle_route(rec, stack, out)
            elif t == "middleware":
                _handle_middleware(rec, out)
            elif t == "route_file":
                _handle_route_file(rec, out)
            elif t == "error":
                out.errors += 1
                out.coverage.append(
                    CoverageEntry(
                        path=file_path or "?",
                        language=Language.PHP,
                        stack=stack,
                        status=CoverageStatus.PARSE_FAILED,
                        parser=PARSER_NAME,
                        reason=rec.get("message"),
                    )
                )

    out.files_seen = len(seen_files)
    return out


def _handle_symbol(rec: dict, stack: Stack, out: DumpParse) -> None:
    kind = _SYMBOL_KIND_MAP.get(rec.get("kind", ""), SymbolKind.CLASS)
    file_path = rec["file"]
    qn = rec["qualified_name"]
    start_line = rec.get("start_line") or 1
    end_line = rec.get("end_line")
    sid = ids.symbol_id(stack, file_path, kind.value, qn, start_line)

    parent_id = None
    parent_qn = rec.get("parent_qn")
    if parent_qn:
        parent_id = out.qn_index.get((file_path, parent_qn))

    sym = Symbol(
        id=sid,
        stack=stack,
        language=Language.PHP,
        kind=kind,
        name=rec.get("name") or qn,
        qualified_name=qn,
        location=Location(path=file_path, start_line=start_line, end_line=end_line),
        parent_id=parent_id,
        signature=rec.get("signature"),
        modifiers=rec.get("modifiers") or [],
        attrs=rec.get("attrs") or {},
        parser=PARSER_NAME,
    )
    out.symbols.append(sym)
    out.qn_index[(file_path, qn)] = sid
    out.symbol_meta[(file_path, qn)] = {"kind": rec.get("kind"), "attrs": rec.get("attrs") or {}, "symbol": sym}


def _handle_ref(rec: dict, stack: Stack, out: DumpParse) -> None:
    kind = _REF_KIND_MAP.get(rec.get("kind", ""))
    if kind is None:
        return
    file_path = rec["file"]
    from_qn = rec.get("from_qn")
    from_symbol_id = out.qn_index.get((file_path, from_qn)) if from_qn else None
    line = rec.get("line") or 1
    ref = Reference(
        id=ids.ref_id(kind.value, from_symbol_id, rec.get("target_name") or "", file_path, line),
        kind=kind,
        from_symbol_id=from_symbol_id,
        target_name=rec.get("target_name") or "",
        location=Location(path=file_path, start_line=line, start_col=rec.get("col")),
        args_summary=rec.get("args_summary"),
    )
    out.references.append(ref)
    args_rest = rec.get("args_rest")
    if isinstance(args_rest, str):
        out.more_arguments[ref.id] = args_rest


def _handle_taint(rec: dict, stack: Stack, out: DumpParse) -> None:
    file_path = rec["file"]
    symbol_qn = rec.get("symbol_qn")
    symbol_id = out.qn_index.get((file_path, symbol_qn)) if symbol_qn else None
    line = rec.get("line") or 1
    col = rec.get("col")
    node = TaintNode(
        id=ids.node_id(file_path, line, col, rec.get("role", "source"), rec.get("sub_kind", "")),
        role=rec.get("role", "source"),
        sub_kind=rec.get("sub_kind", ""),
        location=Location(path=file_path, start_line=line, start_col=col),
        symbol_id=symbol_id,
        snippet=(rec.get("snippet") or "")[:1000],
        pattern_id=rec.get("pattern_id", ""),
        engine=PARSER_NAME,
        confidence=Confidence(rec.get("confidence", "low")),
        attrs=rec.get("attrs") or {},
    )
    out.taint_nodes.append(node)


def _handle_route(rec: dict, stack: Stack, out: DumpParse) -> None:
    file_path = rec["file"]
    line = rec.get("line") or 1
    methods = rec.get("methods") or ["ANY"]
    path_val = rec.get("path") or "/"
    rid = ids.route_id(stack, methods, path_val, file_path, line)
    route = Route(
        id=rid,
        stack=stack,
        methods=methods,
        path=path_val,
        name=rec.get("name"),
        handler_raw=rec.get("handler_raw") or "?",
        handler_symbol_id=None,
        middleware=rec.get("middleware") or [],
        params=rec.get("params") or [],
        route_model_bindings={},
        location=Location(path=file_path, start_line=line),
        group_prefix=rec.get("group_prefix"),
        domain=rec.get("domain"),
        auth_required=None,
    )
    out.routes.append(route)
    group_namespace = rec.get("namespace")
    if isinstance(group_namespace, str) and group_namespace:
        out.route_namespace[rid] = group_namespace


def _handle_route_file(rec: dict, out: DumpParse) -> None:
    route_file = rec.get("route_file")
    if not isinstance(route_file, str) or not route_file:
        return
    prefix = rec.get("prefix")
    middleware = rec.get("middleware") or []
    out.route_file_groups.append(
        RouteFileGroup(
            route_file=route_file,
            prefix=prefix.strip("/") if isinstance(prefix, str) else None,
            middleware=tuple(m for m in middleware if isinstance(m, str)),
        )
    )


def _handle_middleware(rec: dict, out: DumpParse) -> None:
    out.middleware.append(
        MiddlewareInfo(
            alias=rec.get("alias") or "?",
            symbol_id=None,
            category=rec.get("category") or "other",
            **{"global": bool(rec.get("global", False))},
        )
    )
