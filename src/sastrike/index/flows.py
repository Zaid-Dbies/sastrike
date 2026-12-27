"""Structural edges (route -> handler -> view/model/validation/call) and the intraprocedural
heuristic join.

`build_structural_edges` wires the web surface together from what the indexers already recorded:
Route rows, Symbol rows and Reference rows. It never invents symbols — if a handler/view/model can't
be resolved to an indexed symbol, no edge is emitted for that hop (the AI/Auditor sees the gap via
coverage).

`join_intraprocedural` is the "engine-assisted-plus-AI" fallback: for any function/method that
contains both a source and a sink taint node, but no engine proved a real dataflow path between them,
emit a low-confidence Flow(complete=False) so the index at least says "these two are in the same
function" — a sanitizer/guard node sitting between them in line order downgrades it to
`sanitized_by=[...]` rather than dropping it (the AI still needs to judge whether the sanitizer
actually covers this path).
"""

from __future__ import annotations

import re

from sastrike.contracts.codeindex import EdgeKind, Flow, FlowEdge, ReferenceKind, Symbol, SymbolKind
from sastrike.contracts.finding import Confidence
from sastrike.index.db import CodeIndexDB
from sastrike.index.ids import edge_id, flow_id
from sastrike.logging import get_logger

log = get_logger(__name__)

_ENGINE = "index-heuristic"

_AT_HANDLER = re.compile(r"^([\w\\]+)@(\w+)$")
_ARRAY_HANDLER = re.compile(r"\[\s*([\w\\]+)\s*::\s*class\s*,\s*['\"](\w+)['\"]\s*\]")
_INVOKABLE = re.compile(r"^([\w\\]+)\s*::\s*class$")
# A bare class string ('FileUploader'): how Laravel 5-7 route files name an invokable controller.
_BARE_CLASS = re.compile(r"^[\w\\]+$")
_INVOKE = "__invoke"
# php-parser records a class by its Laravel role where it has one, so a handler's class is not
# always kind `class`.
_HANDLER_CLASS_KINDS = (SymbolKind.CLASS, SymbolKind.CONTROLLER)


def _simple(name: str) -> str:
    return name.rsplit("\\", 1)[-1].rsplit("::", 1)[-1]


def _find_class(db: CodeIndexDB, class_name: str) -> Symbol | None:
    """The indexed class a name refers to: by exact qualified name, else the one class whose
    qualified name ends with the name as written. Same-named classes in different namespaces are
    never guessed between."""
    sym = db.symbol_by_qualified_name(class_name)
    if sym is not None:
        return sym
    written = class_name.lstrip("\\")
    simple = _simple(written)
    by_qn: dict[str, Symbol] = {}
    for kind in _HANDLER_CLASS_KINDS:
        for s in db.symbols(kind=kind, name_like=simple):
            if s.name == simple and (s.qualified_name == written or s.qualified_name.endswith(f"\\{written}")):
                by_qn.setdefault(s.qualified_name, s)
    if len(by_qn) == 1:
        return next(iter(by_qn.values()))
    if by_qn:
        log.info("index.flows.ambiguous_class", name=class_name, candidates=len(by_qn))
    return None


def _find_method(db: CodeIndexDB, class_sym: Symbol, method_name: str) -> Symbol | None:
    """A class can be indexed twice (tree-sitter and php-parser each record it, with different
    ids), so a method belongs to it by qualified name as well as by parent id."""
    wanted_qn = f"{class_sym.qualified_name}::{method_name}"
    for s in db.symbols(kind="method", file=class_sym.location.path):
        if s.name == method_name and (s.parent_id == class_sym.id or s.qualified_name == wanted_qn):
            return s
    return None


def resolve_handler(db: CodeIndexDB, handler_raw: str) -> Symbol | None:
    """Resolve a Route.handler_raw ('X@show', [X::class,'show'], 'X::class' or bare 'X' invokable) to
    a symbol."""
    m = _AT_HANDLER.match(handler_raw.strip())
    if m:
        cls = _find_class(db, m.group(1))
        return _find_method(db, cls, m.group(2)) if cls else None
    m = _ARRAY_HANDLER.search(handler_raw)
    if m:
        cls = _find_class(db, m.group(1))
        return _find_method(db, cls, m.group(2)) if cls else None
    m = _INVOKABLE.match(handler_raw.strip())
    if m:
        cls = _find_class(db, m.group(1))
        return _find_method(db, cls, _INVOKE) if cls else None
    if _BARE_CLASS.match(handler_raw.strip()):
        cls = _find_class(db, handler_raw.strip())
        return _find_method(db, cls, _INVOKE) if cls else None
    return None


def _view_symbol_for(db: CodeIndexDB, view_name: str) -> Symbol | None:
    expected_path = "resources/views/" + view_name.replace(".", "/") + ".blade.php"
    for s in db.symbols(kind="view"):
        if s.location.path == expected_path or s.attrs.get("view_name") == view_name:
            return s
    # fall back: any symbol at all declared in that file (blade compiler may not tag kind=view)
    candidates = db.symbols(file=expected_path)
    return candidates[0] if candidates else None


def build_structural_edges(db: CodeIndexDB) -> dict[str, int]:
    edges: list[FlowEdge] = []
    routes = db.routes()
    middleware_by_alias = {m.alias: m for m in db.middleware_list()}
    all_symbols_by_id = {s.id: s for s in db.symbols()}

    for route in routes:
        handler_sym = None
        if route.handler_symbol_id:
            handler_sym = all_symbols_by_id.get(route.handler_symbol_id)
        if handler_sym is None:
            handler_sym = resolve_handler(db, route.handler_raw)

        if handler_sym is not None:
            edges.append(FlowEdge(
                id=edge_id(EdgeKind.ROUTE_DISPATCH, route.id, handler_sym.id, route.location.path, route.location.start_line),
                kind=EdgeKind.ROUTE_DISPATCH, from_id=route.id, to_id=handler_sym.id, location=route.location,
                engine=_ENGINE, confidence=Confidence.HIGH,
            ))

            # VALIDATION: a typed parameter of the handler whose class name looks like a FormRequest.
            # Best-effort baseline: any class symbol named `<...>Request` referenced in the handler's
            # signature text. Full semantic "extends FormRequest" resolution is php-parser's job.
            sig = handler_sym.signature or ""
            for type_hint in re.findall(r"([A-Z][\w\\]*Request)\s+\$\w+", sig):
                req_sym = _find_class(db, type_hint)
                if req_sym is not None:
                    edges.append(FlowEdge(
                        id=edge_id(EdgeKind.VALIDATION, handler_sym.id, req_sym.id, handler_sym.location.path,
                                  handler_sym.location.start_line),
                        kind=EdgeKind.VALIDATION, from_id=handler_sym.id, to_id=req_sym.id,
                        location=handler_sym.location, engine=_ENGINE, confidence=Confidence.MEDIUM,
                    ))

            # VIEW_RENDER: RENDERS_VIEW references whose enclosing symbol is this handler.
            for ref in db.references_from(handler_sym.id):
                if ref.kind != ReferenceKind.RENDERS_VIEW:
                    continue
                view_sym = _view_symbol_for(db, ref.target_name)
                if view_sym is None:
                    continue
                edges.append(FlowEdge(
                    id=edge_id(EdgeKind.VIEW_RENDER, handler_sym.id, view_sym.id, ref.location.path, ref.location.start_line),
                    kind=EdgeKind.VIEW_RENDER, from_id=handler_sym.id, to_id=view_sym.id, location=ref.location,
                    engine=_ENGINE, confidence=Confidence.HIGH, attrs={"view": ref.target_name},
                ))
                # VIEW_VAR: variables passed to the view mapped to the view's known echo nodes, when the
                # view symbol carries that info (populated by the blade sidecar).
                raw_echos = view_sym.attrs.get("raw_echos") or []
                escaped_echos = view_sym.attrs.get("escaped_echos") or []
                for echo in [*raw_echos, *escaped_echos]:
                    node_id_ = echo.get("node_id") if isinstance(echo, dict) else None
                    if node_id_:
                        edges.append(FlowEdge(
                            id=edge_id(EdgeKind.VIEW_VAR, handler_sym.id, node_id_, ref.location.path, ref.location.start_line),
                            kind=EdgeKind.VIEW_VAR, from_id=handler_sym.id, to_id=node_id_, location=ref.location,
                            engine=_ENGINE, confidence=Confidence.LOW,
                        ))

        # MIDDLEWARE: independent of whether the handler resolved.
        for alias in route.middleware:
            mw = middleware_by_alias.get(alias)
            if mw is not None and mw.symbol_id:
                edges.append(FlowEdge(
                    id=edge_id(EdgeKind.MIDDLEWARE, route.id, mw.symbol_id, route.location.path, route.location.start_line),
                    kind=EdgeKind.MIDDLEWARE, from_id=route.id, to_id=mw.symbol_id, location=route.location,
                    engine=_ENGINE, confidence=Confidence.MEDIUM, attrs={"alias": alias},
                ))

        # MODEL_BIND: route param -> model qualified name. Independent of handler resolution.
        for param, model_qn in route.route_model_bindings.items():
            model_sym = db.symbol_by_qualified_name(model_qn) or _find_class(db, model_qn)
            if model_sym is not None:
                edges.append(FlowEdge(
                    id=edge_id(EdgeKind.MODEL_BIND, route.id, model_sym.id, route.location.path, route.location.start_line),
                    kind=EdgeKind.MODEL_BIND, from_id=route.id, to_id=model_sym.id, location=route.location,
                    engine=_ENGINE, confidence=Confidence.MEDIUM, attrs={"param": param},
                ))

    # CALL edges from any resolved CALL/STATIC_ACCESS/NEW reference.
    for ref in db.all_references():
        if ref.kind not in (ReferenceKind.CALL, ReferenceKind.STATIC_ACCESS, ReferenceKind.NEW):
            continue
        if not ref.from_symbol_id or not ref.target_symbol_id:
            continue
        edges.append(FlowEdge(
            id=edge_id(EdgeKind.CALL, ref.from_symbol_id, ref.target_symbol_id, ref.location.path, ref.location.start_line),
            kind=EdgeKind.CALL, from_id=ref.from_symbol_id, to_id=ref.target_symbol_id, location=ref.location,
            engine=_ENGINE, confidence=Confidence.HIGH,
        ))

    if edges:
        db.upsert_edges(edges)
    log.info("flows.structural_edges", count=len(edges))
    return {"edges": len(edges)}


def join_intraprocedural(db: CodeIndexDB) -> dict[str, int]:
    sources = db.taint_nodes(role="source")
    sinks = db.taint_nodes(role="sink")
    sanitizers = [*db.taint_nodes(role="sanitizer"), *db.taint_nodes(role="guard")]

    by_symbol_sources: dict[str, list] = {}
    for t in sources:
        if t.symbol_id:
            by_symbol_sources.setdefault(t.symbol_id, []).append(t)
    by_symbol_sinks: dict[str, list] = {}
    for t in sinks:
        if t.symbol_id:
            by_symbol_sinks.setdefault(t.symbol_id, []).append(t)
    by_symbol_sanitizers: dict[str, list] = {}
    for t in sanitizers:
        if t.symbol_id:
            by_symbol_sanitizers.setdefault(t.symbol_id, []).append(t)

    flows: list[Flow] = []
    for sid, srcs in by_symbol_sources.items():
        sks = by_symbol_sinks.get(sid)
        if not sks:
            continue
        sans = by_symbol_sanitizers.get(sid, [])
        for source in srcs:
            for sink in sks:
                lo, hi = sorted([source.location.start_line, sink.location.start_line])
                between = [s.id for s in sans if lo < s.location.start_line < hi]
                flows.append(Flow(
                    id=flow_id(source.id, sink.id, _ENGINE), source_id=source.id, sink_id=sink.id, edge_ids=[],
                    engine=_ENGINE, complete=False, sanitized_by=between, confidence=Confidence.LOW,
                    notes=("sanitizer/guard present between source and sink in line order" if between else
                           "same-function heuristic join; no confirmed dataflow path"),
                ))

    if flows:
        db.upsert_flows(flows)
    log.info("flows.intraprocedural", count=len(flows))
    return {"flows": len(flows)}
