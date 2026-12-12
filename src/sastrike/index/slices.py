"""build_slices: partition the index into FeatureSlices.

A slice is built by BFS outward from an entry point — a route (or several routes grouped together,
see below) or a non-web entry point (job/command/listener) — over the structural edge kinds that
describe "what this entry reaches": ROUTE_DISPATCH, CALL, VALIDATION, VIEW_RENDER, MODEL_BIND, EVENT.
As a fallback for files an engine's resolver couldn't turn into a CALL edge, the BFS also expands
through IMPORT references: the first time a file is visited, every IMPORT reference declared in that
file that resolves to a target-internal file (its `target_symbol_id` if the resolver bound it, else a
relative/absolute path guess against the importing file's directory) pulls that file's whole symbol
set in at depth+1. Traversal stops at `max_depth` hops or once the slice's file-token budget exceeds
`max_tokens` (whichever comes first), and `truncated=True` is set when the *token budget* cut it short
(NOT when a group was merely split for size — see below).

Route grouping: routes
are grouped so that one slice is one handler MODULE — one coherent unit of AI review, not "every route
that happens to share a resolver's guess":
  - the handler is a METHOD of a real controller class (SymbolKind.CLASS/CONTROLLER) -> group by that
    class's symbol id (all of a controller's actions become one slice, as before)
  - the handler is a resolved free function (Express-style: `app.get('/x', handler)`) -> group by the
    handler's FILE path, so every route whose free-function handler lives in one module file becomes one
    slice (this is what stops a shared registration file like server.ts from being pulled whole into
    dozens of separate per-function slices)
  - the handler didn't resolve to any symbol at all (commonly a middleware-only registration such as
    `app.use(someMiddleware)`, or a genuinely unresolved reference) -> group by the route's path prefix
    (first two path segments), named 'middleware-only: <prefix> (N routes)'. A pathprefix:: group is
    entirely skipped (not turned into a slice) when every one of its routes' registration files is
    already a "shared file" (see `shared_files()`) — the routes add no context AI doesn't already get
    from the module shared-file extracts.

Every FeatureSlice built from a route group (file:: or class::) carries `module_route_ids`: the full
list of route ids in that module, even when the module was split into several slices for size — each
split chunk still carries the WHOLE module's route list, not just its own bucket's, so downstream
consumers can compare "routes I own" against "routes my module has" regardless of which chunk they're
looking at.

Any resulting group larger than `max_routes_per_slice` is split — first by path prefix, then (if a
prefix bucket is still oversized) into path-ordered chunks of `max_routes_per_slice` — and each split
piece is named with a '[i/N]' suffix. Splitting for size is NOT truncation: a split slice's
`truncated` reflects only whether ITS OWN BFS hit the token budget.
"""

from __future__ import annotations

import posixpath
from collections import deque

from sastrike.contracts.codeindex import (
    EdgeKind,
    FeatureSlice,
    Reference,
    ReferenceKind,
    Route,
    Symbol,
    SymbolKind,
)
from sastrike.contracts.index import Stack
from sastrike.index.db import CodeIndexDB
from sastrike.index.ids import slice_id
from sastrike.logging import get_logger

log = get_logger(__name__)

_TRAVERSE_KINDS = {
    EdgeKind.ROUTE_DISPATCH, EdgeKind.CALL, EdgeKind.VALIDATION, EdgeKind.VIEW_RENDER,
    EdgeKind.MODEL_BIND, EdgeKind.EVENT,
}
_ENTRY_KINDS = {SymbolKind.JOB, SymbolKind.COMMAND, SymbolKind.LISTENER}
_CLASS_LIKE_KINDS = {SymbolKind.CLASS, SymbolKind.CONTROLLER}
_DEFAULT_MAX_ROUTES_PER_SLICE = 12
# Candidate extensions/index-files tried when guessing what a relative/absolute IMPORT specifier
# resolves to. Deliberately generic (no per-language AST knowledge is available at this layer) — this
# mainly benefits JS/TS, whose import specifiers are literal (relative) file paths; PHP/Python imports
# are namespace/dotted-module based and simply won't match `startswith((".", "/"))` below, so this is a
# no-op (not a regression) for those stacks.
_IMPORT_EXTS = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".php", ".py")


def _path_prefix(path: str, segments: int = 2) -> str:
    parts = [p for p in path.split("/") if p]
    return "/" + "/".join(parts[:segments]) if parts else "/"


def _class_handler_parent(handler: Symbol, symbol_by_id: dict[str, Symbol]) -> Symbol | None:
    """The enclosing class/controller symbol if `handler` is a real method of one, else None."""
    if handler.kind != SymbolKind.METHOD or not handler.parent_id:
        return None
    parent = symbol_by_id.get(handler.parent_id)
    if parent is not None and parent.kind in _CLASS_LIKE_KINDS:
        return parent
    return None


def _group_routes(routes: list[Route], symbol_by_id: dict[str, Symbol]) -> list[tuple[str, list[Route]]]:
    groups: dict[str, list[Route]] = {}
    order: list[str] = []
    for r in routes:
        handler = symbol_by_id.get(r.handler_symbol_id) if r.handler_symbol_id else None
        if handler is None:
            key = f"pathprefix::{_path_prefix(r.path)}"
        else:
            cls = _class_handler_parent(handler, symbol_by_id)
            key = f"class::{cls.id}" if cls is not None else f"file::{handler.location.path}"
        if key not in groups:
            order.append(key)
        groups.setdefault(key, []).append(r)
    return [(k, groups[k]) for k in order]


def _split_oversized_group(routes: list[Route], max_routes_per_slice: int) -> list[list[Route]]:
    """[routes] if within budget, else split by path prefix, then by path-ordered chunks."""
    if len(routes) <= max_routes_per_slice:
        return [routes]

    by_prefix: dict[str, list[Route]] = {}
    order: list[str] = []
    for r in routes:
        p = _path_prefix(r.path)
        if p not in by_prefix:
            order.append(p)
        by_prefix.setdefault(p, []).append(r)

    buckets: list[list[Route]] = []
    for p in order:
        sub = by_prefix[p]
        if len(sub) <= max_routes_per_slice:
            buckets.append(sub)
        else:
            sub_sorted = sorted(sub, key=lambda r: r.path)
            buckets.extend(sub_sorted[i:i + max_routes_per_slice] for i in range(0, len(sub_sorted), max_routes_per_slice))
    return buckets


def _route_name(key: str, routes: list[Route], symbol_by_id: dict[str, Symbol]) -> str:
    first = routes[0]
    methods = ",".join(first.methods)

    if key.startswith("pathprefix::"):
        prefix = key.split("::", 1)[1]
        return f"middleware-only: {prefix} ({len(routes)} routes)"

    handler = symbol_by_id.get(first.handler_symbol_id) if first.handler_symbol_id else None
    handler_label = handler.qualified_name.split("\\")[-1] if handler else first.handler_raw

    if len(routes) == 1:
        return f"{methods} {first.path} → {handler_label}"

    if key.startswith("class::") and handler is not None and handler.parent_id:
        parent = symbol_by_id.get(handler.parent_id)
        cls_name = parent.name if parent else handler_label
        return f"{cls_name} ({len(routes)} routes, e.g. {methods} {first.path})"

    # file:: group — every route whose free-function handler lives in one module file
    module = key.split("::", 1)[1]
    return f"{module} ({len(routes)} routes, e.g. {methods} {first.path})"


def _resolve_import_target(importing_file: str, target_name: str, files_index: set[str]) -> str | None:
    """Best-effort: a relative/absolute IMPORT specifier -> a path already known to the index."""
    if not target_name or not target_name.startswith((".", "/")):
        return None  # bare package name (npm/pip/composer) — not target-internal
    base = target_name.lstrip("/") if target_name.startswith("/") else (
        posixpath.normpath(posixpath.join(posixpath.dirname(importing_file), target_name))
    )
    candidates = [base + ext for ext in _IMPORT_EXTS]
    candidates += [posixpath.join(base, "index" + ext) for ext in _IMPORT_EXTS if ext]
    for c in candidates:
        if c in files_index:
            return c
    return None


def _bfs(
    db: CodeIndexDB, edges_by_from: dict[str, list], start_ids: list[str], max_depth: int,
    symbol_by_id: dict[str, Symbol], max_tokens: int, import_refs_by_file: dict[str, list[Reference]],
    files_index: set[str], symbols_by_file: dict[str, list[Symbol]],
) -> tuple[set[str], set[str], int, int, bool]:
    """Returns (visited_symbol_ids, file_paths, depth_reached, est_tokens, truncated)."""
    visited_nodes: set[str] = set(start_ids)
    visited_symbols: set[str] = set()
    file_paths: set[str] = set()
    import_expanded_files: set[str] = set()
    token_total = 0
    truncated = False
    frontier: deque[tuple[str, int]] = deque((sid, 0) for sid in start_ids)
    depth_reached = 0

    def consider_file(path: str) -> bool:
        nonlocal token_total, truncated
        if path in file_paths:
            return True
        tokens = db.file_tokens(path)
        if token_total + tokens > max_tokens and file_paths:
            truncated = True
            return False
        file_paths.add(path)
        token_total += tokens
        return True

    while frontier:
        node_id, depth = frontier.popleft()
        depth_reached = max(depth_reached, depth)
        sym = symbol_by_id.get(node_id)
        if sym is not None and node_id not in visited_symbols:
            visited_symbols.add(node_id)
            if not consider_file(sym.location.path):
                continue

            # IMPORT-reference fallback expansion: first time this file is visited, pull in the whole
            # symbol set of every target-internal file it imports, one hop deeper.
            if sym.location.path not in import_expanded_files and depth < max_depth:
                import_expanded_files.add(sym.location.path)
                for ref in import_refs_by_file.get(sym.location.path, []):
                    target_file = None
                    target_sym = symbol_by_id.get(ref.target_symbol_id) if ref.target_symbol_id else None
                    if target_sym is not None:
                        target_file = target_sym.location.path
                    else:
                        target_file = _resolve_import_target(sym.location.path, ref.target_name, files_index)
                    if not target_file or target_file == sym.location.path:
                        continue
                    for other_sym in symbols_by_file.get(target_file, []):
                        if other_sym.id not in visited_nodes:
                            visited_nodes.add(other_sym.id)
                            frontier.append((other_sym.id, depth + 1))

        if depth >= max_depth:
            continue
        for e in edges_by_from.get(node_id, []):
            if e.kind not in _TRAVERSE_KINDS:
                continue
            if e.to_id in visited_nodes:
                continue
            visited_nodes.add(e.to_id)
            frontier.append((e.to_id, depth + 1))

    return visited_symbols, file_paths, depth_reached, token_total, truncated


def _taint_and_flows_for(db: CodeIndexDB, visited_symbols: set[str]) -> tuple[set[str], set[str]]:
    taint_ids: set[str] = set()
    for sid in visited_symbols:
        for t in db.taint_nodes(symbol_id=sid):
            taint_ids.add(t.id)
    flow_ids = {f.id for f in db.flows() if f.source_id in taint_ids or f.sink_id in taint_ids}
    return taint_ids, flow_ids


def shared_files(slices: list[FeatureSlice], threshold: int = 3) -> set[str]:
    """Files appearing in MORE than `threshold` slices — shared infrastructure (route tables, auth helpers)
    that goes into the Global Security Context once instead of whole into every slice."""
    counts: dict[str, int] = {}
    for s in slices:
        for p in s.file_paths:
            counts[p] = counts.get(p, 0) + 1
    return {p for p, n in counts.items() if n > threshold}


def build_slices(
    db: CodeIndexDB, max_tokens: int = 60_000, max_depth: int = 6,
    max_routes_per_slice: int = _DEFAULT_MAX_ROUTES_PER_SLICE, shared_file_threshold: int = 3,
) -> list[FeatureSlice]:
    symbol_by_id = {s.id: s for s in db.symbols()}
    symbols_by_file: dict[str, list[Symbol]] = {}
    for s in symbol_by_id.values():
        symbols_by_file.setdefault(s.location.path, []).append(s)

    all_edges = db.all_edges()
    edges_by_from: dict[str, list] = {}
    for e in all_edges:
        edges_by_from.setdefault(e.from_id, []).append(e)

    import_refs_by_file: dict[str, list[Reference]] = {}
    for ref in db.all_references():
        if ref.kind == ReferenceKind.IMPORT:
            import_refs_by_file.setdefault(ref.location.path, []).append(ref)
    files_index = {row["path"] for row in db.all_files()}

    slices: list[FeatureSlice] = []
    covered_symbols: set[str] = set()

    def _build_group_slices(key: str, group_routes: list[Route]) -> list[FeatureSlice]:
        module_route_ids = [r.id for r in group_routes]
        buckets = _split_oversized_group(group_routes, max_routes_per_slice)
        n_buckets = len(buckets)
        group_slices: list[FeatureSlice] = []
        for i, bucket in enumerate(buckets, start=1):
            root_ids = [r.id for r in bucket]
            visited_symbols, file_paths, depth, tokens, truncated = _bfs(
                db, edges_by_from, root_ids, max_depth, symbol_by_id, max_tokens, import_refs_by_file,
                files_index, symbols_by_file,
            )
            for r in bucket:
                file_paths.add(r.location.path)
            taint_ids, flow_ids = _taint_and_flows_for(db, visited_symbols)

            name = _route_name(key, bucket, symbol_by_id)
            if n_buckets > 1:
                name = f"{name} [{i}/{n_buckets}]"

            sid_slice = slice_id(bucket[0].stack, root_ids)
            group_slices.append(FeatureSlice(
                id=sid_slice, name=name, stack=bucket[0].stack, root_ids=root_ids,
                module_route_ids=module_route_ids,
                symbol_ids=sorted(visited_symbols), file_paths=sorted(file_paths), taint_node_ids=sorted(taint_ids),
                flow_ids=sorted(flow_ids), est_tokens=tokens, depth=depth, truncated=truncated,
            ))
            covered_symbols.update(visited_symbols)
        return group_slices

    route_groups = _group_routes(db.routes(), symbol_by_id)
    module_groups = [(k, rs) for k, rs in route_groups if not k.startswith("pathprefix::")]
    prefix_groups = [(k, rs) for k, rs in route_groups if k.startswith("pathprefix::")]

    for key, group_routes in module_groups:
        slices.extend(_build_group_slices(key, group_routes))

    shared = shared_files(slices, shared_file_threshold)

    skipped_middleware_only = 0
    for key, group_routes in prefix_groups:
        if all(r.location.path in shared for r in group_routes):
            skipped_middleware_only += len(group_routes)
            continue
        slices.extend(_build_group_slices(key, group_routes))

    if skipped_middleware_only:
        log.info("slices.middleware_only_in_global_context", count=skipped_middleware_only)

    # non-web entry points: jobs / commands / listeners not already reached by a route slice
    for sym in db.symbols():
        if sym.kind not in _ENTRY_KINDS or sym.id in covered_symbols:
            continue
        visited_symbols, file_paths, depth, tokens, truncated = _bfs(
            db, edges_by_from, [sym.id], max_depth, symbol_by_id, max_tokens, import_refs_by_file,
            files_index, symbols_by_file,
        )
        taint_ids, flow_ids = _taint_and_flows_for(db, visited_symbols)
        sid_slice = slice_id(sym.stack, [sym.id])
        slices.append(FeatureSlice(
            id=sid_slice, name=f"{sym.kind.value}: {sym.qualified_name}", stack=sym.stack or _default_stack(),
            root_ids=[sym.id], symbol_ids=sorted(visited_symbols), file_paths=sorted(file_paths),
            taint_node_ids=sorted(taint_ids), flow_ids=sorted(flow_ids), est_tokens=tokens, depth=depth,
            truncated=truncated,
        ))
        covered_symbols |= visited_symbols

    if slices:
        db.upsert_slices(slices)
    log.info("slices.built", count=len(slices))
    return slices


def _default_stack() -> Stack:
    return Stack.PHP_GENERIC
