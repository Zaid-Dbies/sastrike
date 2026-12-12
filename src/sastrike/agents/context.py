"""Context builder for the SAST agent.

Turns ONE FeatureSlice (or a batch of indexed-only "sweep" files) into a token-budgeted SliceContext,
then renders it as the exact [system, user] ChatMessage pair the SAST agent hands to the router. The
system message is `compose_system_prompt(sast.md)` (BOUNDARY_CLAUSE + the frozen role prompt); the
user message is Sastrike's own structured orientation (routes, handler chain, taint nodes, partial
flows, engine findings — facts the deterministic index produced, never raw attacker content) followed
by every file's numbered text wrapped by `wrap_untrusted()`.

Token estimate throughout: chars / CHARS_PER_TOKEN (3.5), matching router/router.py's own estimator.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sastrike.agents.boundary import render_single_line, truncate_snippet, wrap_untrusted
from sastrike.agents.global_context import MAX_DEF_LINES, GlobalSecurityContext, _cached_all_references, render_extract
from sastrike.agents.prompt_loader import compose_system_prompt, load_prompt
from sastrike.contracts.codeindex import (
    CoverageStatus,
    FeatureSlice,
    Reference,
    ReferenceKind,
    Symbol,
    SymbolKind,
)
from sastrike.contracts.finding import Engine, Finding
from sastrike.index.db import CodeIndexDB
from sastrike.logging import get_logger
from sastrike.router.base import ChatMessage

log = get_logger(__name__)

CHARS_PER_TOKEN = 3.5
EXCERPT_WINDOW = 25
SWEEP_DEFAULT_MAX_TOKENS = 40_000
CITE_INSTRUCTION = "Cite lines by copying the text after `N| ` exactly."

# Whole-file inclusion priority, lowest first: the route/handler file, then FormRequests, models,
# views, then everything else (ordered by taint-node count, most first — see _order_files).
_PRIORITY_HANDLER = 0
_PRIORITY_FORM_REQUEST = 1
_PRIORITY_MODEL = 2
_PRIORITY_VIEW = 3
_PRIORITY_OTHER = 4


class SliceFile(BaseModel):
    path: str
    tokens: int
    text_numbered: str
    excerpted: bool = False
    extract: bool = Field(default=False, description="True when this is a module-specific extract of a shared file")


class SliceContext(BaseModel):
    slice_id: str
    name: str
    stack: str
    routes: list[dict[str, Any]] = Field(default_factory=list)
    handler_chain: list[dict[str, Any]] = Field(default_factory=list)
    form_requests: list[dict[str, Any]] = Field(default_factory=list)
    models: list[dict[str, Any]] = Field(default_factory=list)
    views: list[dict[str, Any]] = Field(default_factory=list)
    taint_nodes: list[dict[str, Any]] = Field(default_factory=list)
    partial_flows: list[dict[str, Any]] = Field(default_factory=list)
    engine_findings: list[dict[str, Any]] = Field(default_factory=list)
    files: list[SliceFile] = Field(default_factory=list)
    module_map: list[dict[str, Any]] = Field(default_factory=list)
    est_tokens: int = 0
    excluded_files: list[str] = Field(default_factory=list, description="Slice files not in redacted/ — excluded from AI analysis")
    summary_notes: list[str] = Field(default_factory=list, description="Extra lines surfaced in the rendered summary")
    max_tokens: int = Field(default=0, description="Budget this context was built against; 0 = unbounded/unknown")
    sweep: bool = Field(default=False, description="True for build_sweep_contexts() batches (no route reaches these files)")
    lessons: list[str] = Field(
        default_factory=list,
        description="Rendered lines from the user's own past decisions (sastrike.kb.hints.lessons_for); "
        "shown after the module security map, never in the Global Security Context",
    )


# ---------------------------------------------------------------- line numbering / excerpting


def _numbered_window(lines: list[str], lo: int, hi: int) -> str:
    """1-based inclusive [lo, hi] over `lines`, each prefixed `N| `."""
    return "\n".join(f"{n}| {lines[n - 1]}" for n in range(lo, hi + 1))


def _merge_windows(windows: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not windows:
        return []
    ordered = sorted(windows)
    merged = [ordered[0]]
    for lo, hi in ordered[1:]:
        last_lo, last_hi = merged[-1]
        if lo <= last_hi + 1:
            merged[-1] = (last_lo, max(last_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


def _excerpt_text(lines: list[str], node_lines: list[int], window: int = EXCERPT_WINDOW) -> str:
    """±window-line neighborhoods around every line in `node_lines`, merged, each block numbered by
    its REAL line number (so citations still resolve), blocks separated by a bare '...' line."""
    n = len(lines)
    windows = [(max(1, ln - window), min(n, ln + window)) for ln in node_lines if 1 <= ln <= n]
    merged = _merge_windows(windows)
    blocks = [_numbered_window(lines, lo, hi) for lo, hi in merged]
    return "\n...\n".join(blocks)


# ---------------------------------------------------------------- findings.jsonl (cached by mtime)


@lru_cache(maxsize=8)
def _read_findings_cached(path_str: str, _mtime_ns: int) -> tuple[Finding, ...]:
    last: dict[str, Finding] = {}
    for line in Path(path_str).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        f = Finding.model_validate_json(line)
        last[f.id] = f  # append-only log: last line per id wins
    return tuple(last.values())


def _load_last_findings(run: Any) -> list[Finding]:
    path = run.run_dir / "findings.jsonl"
    if not path.is_file():
        return []
    stat = path.stat()
    return list(_read_findings_cached(str(path), stat.st_mtime_ns))


def _engine_findings_info(run: Any, paths: set[str]) -> list[dict[str, Any]]:
    out = []
    for f in _load_last_findings(run):
        if f.engine == Engine.AI_SAST or f.location.path not in paths:
            continue
        out.append({
            "fingerprint": f.fingerprint, "rule_id": f.rule_id, "category": f.category,
            "severity": f.severity.value, "engine": str(f.engine), "path": f.location.path,
            "start_line": f.location.start_line, "snippet": f.snippet,
        })
    return out


# ---------------------------------------------------------------- symbol/route orientation


def _symbols_for_paths(db: CodeIndexDB, paths: list[str], symbol_ids: set[str]) -> list[Symbol]:
    out: list[Symbol] = []
    for path in paths:
        out.extend(s for s in db.symbols(file=path) if s.id in symbol_ids)
    return out


def _routes_info(db: CodeIndexDB, slice_: FeatureSlice) -> list[dict[str, Any]]:
    routes = []
    for rid in slice_.root_ids:
        r = db.route(rid)
        if r is None:
            continue
        routes.append({
            "id": r.id, "methods": r.methods, "path": r.path, "name": r.name,
            "handler": r.handler_raw, "handler_symbol_id": r.handler_symbol_id, "middleware": r.middleware,
            "auth_required": r.auth_required,
            "location": {"path": r.location.path, "start_line": r.location.start_line},
        })
    return routes


def _taint_nodes_info(db: CodeIndexDB, slice_: FeatureSlice) -> list[dict[str, Any]]:
    out = []
    for tid in slice_.taint_node_ids:
        t = db.taint_node(tid)
        if t is None:
            continue
        out.append({
            "id": t.id, "role": t.role, "sub_kind": t.sub_kind, "path": t.location.path,
            "line": t.location.start_line, "snippet": t.snippet, "symbol_id": t.symbol_id,
            "confidence": t.confidence.value,
        })
    return out


def _loc_snip(db: CodeIndexDB, node_id: str) -> dict[str, Any] | None:
    t = db.taint_node(node_id)
    if t is None:
        return None
    return {"path": t.location.path, "line": t.location.start_line, "snippet": t.snippet, "sub_kind": t.sub_kind}


def _partial_flows_info(db: CodeIndexDB, slice_: FeatureSlice) -> list[dict[str, Any]]:
    # Prefer db.flows(slice_id=...), the index's own query; the slice/flow builders don't
    # currently back-fill Flow.slice_id (see index/slices.py), so fall back to the slice's own
    # (always-correct) `flow_ids` when that query comes back empty.
    flows = db.flows(slice_id=slice_.id)
    if not flows:
        all_flows_by_id = {f.id: f for f in db.flows()}
        flows = [all_flows_by_id[fid] for fid in slice_.flow_ids if fid in all_flows_by_id]
    out = []
    for f in flows:
        if f.complete:
            continue
        out.append({
            "flow_id": f.id, "source": _loc_snip(db, f.source_id), "sink": _loc_snip(db, f.sink_id),
            "confidence": f.confidence.value, "sanitized_by": f.sanitized_by, "notes": f.notes,
        })
    return out


def _order_files(
    db: CodeIndexDB, slice_: FeatureSlice, route_handler_paths: set[str], shared: set[str] | frozenset[str] = frozenset()
) -> list[str]:
    symbol_ids = set(slice_.symbol_ids)
    kinds_by_path: dict[str, set[SymbolKind]] = {}
    for path in slice_.file_paths:
        kinds_by_path[path] = {s.kind for s in db.symbols(file=path) if s.id in symbol_ids}
    taint_count = {path: len(db.taint_nodes(file=path)) for path in slice_.file_paths}

    def priority(path: str) -> tuple[int, int]:
        kinds = kinds_by_path.get(path, set())
        if path in route_handler_paths or SymbolKind.CONTROLLER in kinds:
            p = _PRIORITY_HANDLER
        elif SymbolKind.FORM_REQUEST in kinds:
            p = _PRIORITY_FORM_REQUEST
        elif SymbolKind.MODEL in kinds:
            p = _PRIORITY_MODEL
        elif SymbolKind.VIEW in kinds:
            p = _PRIORITY_VIEW
        else:
            p = _PRIORITY_OTHER
        return (p, -taint_count.get(path, 0))

    return sorted(
        slice_.file_paths,
        key=lambda p: (0 if p in shared and p not in route_handler_paths else 1, *priority(p)),
    )


# ---------------------------------------------------------------- module security map / shared-file extracts


def _module_map(db: CodeIndexDB, slice_: FeatureSlice) -> list[dict[str, Any]]:
    """The module's full route/security map — every sibling endpoint, even ones whose bodies are in
    another split chunk, so 'four of these check ownership and one does not' stays visible."""
    in_chunk = set(slice_.root_ids)
    out = []
    for rid in slice_.module_route_ids or slice_.root_ids:
        r = db.route(rid)
        if r is None:
            continue
        authz: list[str] = []
        if r.handler_symbol_id:
            for n in db.taint_nodes(symbol_id=r.handler_symbol_id):
                if n.role == "guard" or n.sub_kind == "authz_check":
                    authz.append(f"{n.sub_kind} @ {n.location.path}:{n.location.start_line}")
        out.append({
            "methods": r.methods, "path": r.path, "handler": r.handler_raw, "middleware": r.middleware,
            "auth_required": r.auth_required, "authz": authz, "in_this_chunk": rid in in_chunk,
        })
    return out


_CALL_NAME = re.compile(r"^[A-Za-z_$][\w$]*(?:(?:\.|->|::)[A-Za-z_$][\w$]*)*$")


MAX_CALL_HOPS = 4  # how far a module's own calls are followed through shared files (shared -> shared)


def _call_refs_index(db: CodeIndexDB) -> tuple[dict[str, list[Reference]], dict[str, list[Reference]]]:
    """(CALL refs by calling symbol, CALL refs with no enclosing symbol by file) — cached on the db
    object like _cached_all_references. Module-level calls (Express `app.get(..., (req, res) => …)`
    callbacks, top-level statements) often carry no from_symbol_id; they are indexed by file instead."""
    cached = getattr(db, "_ctx_calls_cache", None)
    if cached is None:
        by_from: dict[str, list[Reference]] = {}
        by_file: dict[str, list[Reference]] = {}
        for ref in _cached_all_references(db):
            if ref.kind != ReferenceKind.CALL:
                continue
            if ref.from_symbol_id:
                by_from.setdefault(ref.from_symbol_id, []).append(ref)
            else:
                by_file.setdefault(ref.location.path, []).append(ref)
        cached = (by_from, by_file)
        db._ctx_calls_cache = cached  # type: ignore[attr-defined]
    return cached


def _imports_by_file(db: CodeIndexDB) -> dict[str, set[str]]:
    """importing file -> target-internal files it imports (same resolution as the slice BFS's IMPORT
    fallback: the bound target symbol's file, else a relative/absolute specifier guess). Cached on db."""
    cached = getattr(db, "_ctx_imports_cache", None)
    if cached is None:
        from sastrike.index.slices import _resolve_import_target

        files_index = {row["path"] for row in db.all_files()}
        cached = {}
        for ref in _cached_all_references(db):
            if ref.kind != ReferenceKind.IMPORT:
                continue
            target = db.symbol(ref.target_symbol_id) if ref.target_symbol_id else None
            tpath = target.location.path if target is not None else _resolve_import_target(
                ref.location.path, ref.target_name, files_index)
            if tpath and tpath != ref.location.path:
                cached.setdefault(ref.location.path, set()).add(tpath)
        db._ctx_imports_cache = cached  # type: ignore[attr-defined]
    return cached


def _module_reach(db: CodeIndexDB, owned_paths: frozenset[str], shared: frozenset[str]) -> dict[str, set[str]]:
    """shared file -> symbols in it that this module's OWN code reaches by calls: starting from every call
    located in the module's own (non-shared) files — inside a symbol or at module level — and following
    calls made inside reached shared symbols, up to MAX_CALL_HOPS deep (so shared -> shared hops such as
    challengeUtils.solve() -> webhook.notify() are followed).

    A call reaches a symbol when the index bound it to that symbol, or — for the unbound member/bare calls
    dynamic languages mostly produce (`security.authorize(...)`, `hash(...)`) — when its final identifier
    names a symbol defined in a shared file that the CALLING file imports (or is). That is identifier
    resolution against the index's symbol table and import graph, never keyword matching."""
    key = (owned_paths, shared)
    cache = getattr(db, "_ctx_reach_cache", None)
    if cache is None:
        cache = {}
        db._ctx_reach_cache = cache  # type: ignore[attr-defined]
    if key in cache:
        return cache[key]

    by_from, by_file = _call_refs_index(db)
    imports = _imports_by_file(db)
    names_cache: dict[str, dict[str, list[str]]] = {}

    def names_in(path: str) -> dict[str, list[str]]:
        if path not in names_cache:
            out: dict[str, list[str]] = {}
            for sym in db.symbols(file=path):
                if sym.kind != SymbolKind.MODULE:
                    out.setdefault(sym.name, []).append(sym.id)
            names_cache[path] = out
        return names_cache[path]

    def targets(ref: Reference) -> list[tuple[str, str]]:
        if ref.target_symbol_id:
            t = db.symbol(ref.target_symbol_id)
            return [(t.location.path, t.id)] if t is not None and t.location.path in shared else []
        name = (ref.target_name or "").strip()
        if not _CALL_NAME.match(name):
            return []
        ident = re.split(r"\.|->|::", name)[-1]
        candidates = {ref.location.path} | imports.get(ref.location.path, set())
        return [(p, sid) for p in sorted(candidates & shared) for sid in names_in(p).get(ident, [])]

    reach: dict[str, set[str]] = {}
    frontier: list[Reference] = []
    for p in owned_paths:
        frontier.extend(by_file.get(p, []))
        for sym in db.symbols(file=p):
            frontier.extend(by_from.get(sym.id, []))
    for _hop in range(MAX_CALL_HOPS):
        nxt: list[Reference] = []
        for ref in frontier:
            for path, sid in targets(ref):
                if sid not in reach.setdefault(path, set()):
                    reach[path].add(sid)
                    nxt.extend(by_from.get(sid, []))
        if not nxt:
            break
        frontier = nxt
    cache[key] = reach
    return reach


def module_extract_lines(
    db: CodeIndexDB, slice_: FeatureSlice, path: str, shared: set[str] | frozenset[str] = frozenset()
) -> set[int]:
    """Line selection for a shared file inside a slice that isn't one of this slice's own handler files:
    this slice's own route registrations in `path`, the spans of symbols in `path` that the module's OWN
    (non-shared) files reach by calls (see _module_reach), and taint nodes (±3 lines) inside those symbols.

    Taint nodes of symbols the slice only picked up through the BFS's file-level IMPORT fallback are NOT
    module-specific — that fallback pulls a shared file's whole symbol set into every importing slice, so
    selecting on it re-sent the same lines in ~every slice (Juice Shop: ~34 nodes per slice, 7.4x
    duplication). Taint nodes with no enclosing symbol are module-level code of the shared file (runs at
    import, not per call) and likewise not module-specific. Nothing is dropped from the run: whatever no
    slice shows is reviewed exactly once in a shared-file sweep batch (build_shared_sweep_contexts)."""
    lines: set[int] = set()
    for rid in slice_.root_ids:
        r = db.route(rid)
        if r is not None and r.location.path == path:
            lines |= set(range(r.location.start_line, (r.location.end_line or r.location.start_line) + 1))
    shared_fs = frozenset(shared)
    # "Own code" = the slice's non-shared files: they are sent whole, so every call they make is visible
    # to the model (nested closures / module-level callbacks included — the BFS's symbol_ids often holds
    # only the outer handler).
    owned_paths = frozenset(p for p in slice_.file_paths if p not in shared_fs)
    called = _module_reach(db, owned_paths, shared_fs).get(path, set())
    for n in db.taint_nodes(file=path):
        if n.symbol_id in called:
            lines |= set(range(max(1, n.location.start_line - 3), n.location.start_line + 4))
    for sid in called:
        t = db.symbol(sid)
        if t is None:
            continue
        end = t.location.end_line or t.location.start_line
        lines |= set(range(t.location.start_line, end + 1)) if end - t.location.start_line + 1 <= MAX_DEF_LINES else {t.location.start_line}
    return lines


# ---------------------------------------------------------------- build_slice_context


def build_slice_context(
    db: CodeIndexDB, run: Any, slice_: FeatureSlice, *, max_tokens: int, redacted_root: Path,
    shared: set[str] | frozenset[str] = frozenset(),
) -> SliceContext:
    routes_info = _routes_info(db, slice_)
    # "the handler file" = where the route's HANDLER SYMBOL lives, not where the route is registered
    # (routes/web.php et al. are usually a different file entirely) — resolve via the handler symbol.
    route_handler_paths: set[str] = set()
    for r in routes_info:
        hsid = r.get("handler_symbol_id")
        if not hsid:
            continue
        sym = db.symbol(hsid)
        if sym is not None:
            route_handler_paths.add(sym.location.path)

    # Shared (non-handler) files are shown as module-specific extracts; the orientation summary lists only
    # what falls inside those extracts. Listing every symbol / taint node / flow / engine finding of a
    # shared file re-sent the same file-level facts in every slice (Juice Shop: ~7k of a slice's ~10k
    # summary tokens, 400k across the run) and pointed at lines the slice does not show. Nothing is lost
    # run-wide: items no slice lists go to a shared-file sweep batch (build_shared_sweep_contexts).
    shared_sel: dict[str, set[int]] = {
        p: module_extract_lines(db, slice_, p, shared)
        for p in slice_.file_paths if p in shared and p not in route_handler_paths
    }

    def _visible(path: str | None, line: int | None) -> bool:
        return path not in shared_sel or (line is not None and line in shared_sel[path])

    slice_symbols = _symbols_for_paths(db, slice_.file_paths, set(slice_.symbol_ids))
    handler_chain = [
        {"qualified_name": s.qualified_name, "kind": s.kind.value, "path": s.location.path, "start_line": s.location.start_line}
        for s in slice_symbols if s.kind in (SymbolKind.CONTROLLER, SymbolKind.METHOD, SymbolKind.FUNCTION)
        and _visible(s.location.path, s.location.start_line)
    ]
    form_requests = [
        {"qualified_name": s.qualified_name, "path": s.location.path, "start_line": s.location.start_line,
         "rules": s.attrs.get("rules")}
        for s in slice_symbols if s.kind == SymbolKind.FORM_REQUEST
    ]
    models = [
        {"qualified_name": s.qualified_name, "path": s.location.path, "start_line": s.location.start_line,
         "fillable": s.attrs.get("fillable"), "guarded": s.attrs.get("guarded"),
         "casts": s.attrs.get("casts"), "relations": s.attrs.get("relations")}
        for s in slice_symbols if s.kind == SymbolKind.MODEL
    ]
    views = [
        {"qualified_name": s.qualified_name, "path": s.location.path, "start_line": s.location.start_line,
         "escaped_echos": s.attrs.get("escaped_echos"), "raw_echos": s.attrs.get("raw_echos")}
        for s in slice_symbols if s.kind == SymbolKind.VIEW
    ]

    taint_nodes_info = [n for n in _taint_nodes_info(db, slice_) if _visible(n["path"], n["line"])]
    nodes_by_path: dict[str, list[int]] = {}
    for n in taint_nodes_info:
        nodes_by_path.setdefault(n["path"], []).append(n["line"])

    partial_flows_info = [
        f for f in _partial_flows_info(db, slice_)
        if any(end is not None and _visible(end["path"], end["line"]) for end in (f["source"], f["sink"]))
    ]
    engine_findings_info = [
        f for f in _engine_findings_info(run, set(slice_.file_paths)) if _visible(f["path"], f["start_line"])
    ]
    module_map = _module_map(db, slice_)

    ordered_paths = _order_files(db, slice_, route_handler_paths, shared)

    # Reserve room for the rendered summary (everything above) + the cite instruction, measured
    # against a preliminary context so files never blow the caller's max_tokens budget.
    prelim = SliceContext(
        slice_id=slice_.id, name=slice_.name, stack=slice_.stack.value, routes=routes_info,
        handler_chain=handler_chain, form_requests=form_requests, models=models, views=views,
        taint_nodes=taint_nodes_info, partial_flows=partial_flows_info, engine_findings=engine_findings_info,
        module_map=module_map,
    )
    overhead_chars = len(_render_summary(prelim)) + len(CITE_INSTRUCTION) + 200  # small safety margin
    budget_chars = max(0.0, max_tokens * CHARS_PER_TOKEN - overhead_chars)

    files: list[SliceFile] = []
    excluded: list[str] = []
    notes: list[str] = []
    if shared_sel:
        notes.append(
            "orientation above lists shared files' symbols/taint nodes/flows/engine findings only where they "
            "fall inside this module's extracts. The GLOBAL SECURITY CONTEXT holds only their route, "
            "middleware, guard, sanitizer and authorization lines — NOT sinks; fetch any other omitted line "
            "(sinks included) with read_file before relying on it"
        )
    used_chars = 0.0
    excerpting = False
    excerpted_count = 0

    for path in ordered_paths:
        file_path = redacted_root / path
        if not file_path.is_file():
            excluded.append(path)
            continue
        text = file_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        if not lines:
            continue

        if path in shared and path not in route_handler_paths:
            sel = shared_sel[path]
            if not sel:
                notes.append(
                    f"{path}: shared file, no module-specific lines — GLOBAL SECURITY CONTEXT has its route/"
                    "middleware/guard/sanitizer/authz lines only; read_file for anything else"
                )
                continue
            numbered = render_extract(path, lines, sel)
            used_chars += len(numbered)
            files.append(SliceFile(path=path, tokens=int(len(numbered) / CHARS_PER_TOKEN), text_numbered=numbered, extract=True))
            continue

        if not excerpting:
            numbered = _numbered_window(lines, 1, len(lines))
            chars = len(numbered)
            if files and used_chars + chars > budget_chars:
                excerpting = True
            else:
                used_chars += chars
                files.append(SliceFile(path=path, tokens=int(chars / CHARS_PER_TOKEN), text_numbered=numbered))
                continue

        node_lines = nodes_by_path.get(path)
        if not node_lines:
            notes.append(f"{path}: not included (over budget, no tagged taint nodes) — use read_file if needed")
            continue
        numbered = _excerpt_text(lines, node_lines)
        chars = len(numbered)
        used_chars += chars
        excerpted_count += 1
        files.append(SliceFile(path=path, tokens=int(chars / CHARS_PER_TOKEN), text_numbered=numbered, excerpted=True))

    if excerpted_count:
        notes.append(f"{excerpted_count} files provided as excerpts; use read_file for more")
    if excluded:
        notes.append("excluded from AI analysis (not in redacted analysis set): " + ", ".join(sorted(excluded)))

    return SliceContext(
        slice_id=slice_.id, name=slice_.name, stack=slice_.stack.value, routes=routes_info,
        handler_chain=handler_chain, form_requests=form_requests, models=models, views=views,
        taint_nodes=taint_nodes_info, partial_flows=partial_flows_info, engine_findings=engine_findings_info,
        files=files, module_map=module_map, est_tokens=int((overhead_chars + used_chars) / CHARS_PER_TOKEN),
        excluded_files=excluded, summary_notes=notes, max_tokens=max_tokens,
    )


# ---------------------------------------------------------------- build_sweep_contexts


def build_sweep_contexts(
    db: CodeIndexDB, run: Any, *, max_tokens: int = SWEEP_DEFAULT_MAX_TOKENS, redacted_root: Path
) -> list[SliceContext]:
    """Batch indexed-only files (parsed, not reachable from any route) that contain >=1 sink node into
    ~max_tokens-token groups, each rendered as a SliceContext the same way a real slice is."""
    candidates: list[str] = []
    for entry in db.coverage(status=CoverageStatus.INDEXED_ONLY.value):
        if db.taint_nodes(file=entry.path, role="sink"):
            candidates.append(entry.path)
    candidates.sort()

    batches: list[SliceContext] = []
    batch_paths: list[str] = []
    batch_chars = 0.0
    budget_chars = max_tokens * CHARS_PER_TOKEN

    for path in candidates:
        fp = redacted_root / path
        if not fp.is_file():
            continue  # not in the redacted analysis set — excluded from AI analysis
        chars = len(fp.read_text(encoding="utf-8", errors="replace"))
        if batch_paths and batch_chars + chars > budget_chars:
            batches.append(_build_sweep_batch(db, run, batch_paths, redacted_root, len(batches), max_tokens))
            batch_paths, batch_chars = [], 0.0
        batch_paths.append(path)
        batch_chars += chars

    if batch_paths:
        batches.append(_build_sweep_batch(db, run, batch_paths, redacted_root, len(batches), max_tokens))
    return batches


def _build_sweep_batch(
    db: CodeIndexDB, run: Any, paths: list[str], redacted_root: Path, index: int, max_tokens: int
) -> SliceContext:
    stack = None
    entries_by_path = {e.path: e for e in db.coverage()}
    for path in paths:
        e = entries_by_path.get(path)
        if e is not None and e.stack is not None:
            stack = e.stack
            break
    from sastrike.contracts.index import Stack

    stack_val = (stack or Stack.PHP_GENERIC).value

    taint_nodes_info: list[dict[str, Any]] = []
    for path in paths:
        for t in db.taint_nodes(file=path):
            taint_nodes_info.append({
                "id": t.id, "role": t.role, "sub_kind": t.sub_kind, "path": t.location.path,
                "line": t.location.start_line, "snippet": t.snippet, "symbol_id": t.symbol_id,
                "confidence": t.confidence.value,
            })

    partial_flows_info = []
    for path in paths:
        for f in db.flows(file=path):
            if f.complete:
                continue
            partial_flows_info.append({
                "flow_id": f.id, "source": _loc_snip(db, f.source_id), "sink": _loc_snip(db, f.sink_id),
                "confidence": f.confidence.value, "sanitized_by": f.sanitized_by, "notes": f.notes,
            })

    engine_findings_info = _engine_findings_info(run, set(paths))

    files: list[SliceFile] = []
    used_chars = 0
    for path in paths:
        text = (redacted_root / path).read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        numbered = _numbered_window(lines, 1, len(lines)) if lines else ""
        used_chars += len(numbered)
        files.append(SliceFile(path=path, tokens=int(len(numbered) / CHARS_PER_TOKEN), text_numbered=numbered))

    notes = [(
        "these files are not reachable from any route we found; find sinks reachable from any source "
        "and note if they are dead code"
    )]

    return SliceContext(
        slice_id=f"sweep:{index}", name=f"Sweep batch {index}: unreached sinks", stack=stack_val,
        taint_nodes=taint_nodes_info, partial_flows=partial_flows_info, engine_findings=engine_findings_info,
        files=files, est_tokens=int(used_chars / CHARS_PER_TOKEN), summary_notes=notes,
        max_tokens=max_tokens, sweep=True,
    )


# ---------------------------------------------------------------- build_shared_sweep_contexts

SHARED_SWEEP_NOTE = (
    "shared-file sweep: these lines of files shared by many modules are reached by no module's own code in "
    "the index, so no module chunk shows them. Review each listed sink / flow / engine finding here, once: "
    "report it if it is reachable from attacker input (use read_file for callers or any omitted line), or "
    "say it is not"
)


def _engine_key(f: dict[str, Any]) -> tuple[str, str, str, int]:
    # rule_id is part of the key: two engines' findings on one root cause share a fingerprint (e.g. one
    # model line hit by laravel-dangerous-model-construction + mass-assignment.guarded-or-fillable-wildcard)
    return (f["fingerprint"], f["rule_id"], f["path"], f["start_line"])


_NUMBERED_LINE = re.compile(r"^(\d+)\| ", re.MULTILINE)


def visible_lines(contexts: list[SliceContext], global_ctx: GlobalSecurityContext | None = None) -> set[tuple[str, int]]:
    """(path, line) pairs whose text some unit actually shows: whole files, excerpts and extracts all
    number shown lines `N| `; plus every line of the Global Security Context (sent with every unit)."""
    out: set[tuple[str, int]] = set()
    for c in contexts:
        for f in c.files:
            out |= {(f.path, int(m)) for m in _NUMBERED_LINE.findall(f.text_numbered)}
    for path, ranges in (global_ctx.included if global_ctx else {}).items():
        out |= {(path, n) for lo, hi in ranges for n in range(lo, hi + 1)}
    return out


def coverage_items(contexts: list[SliceContext]) -> tuple[set[str], set[str], set[tuple[str, str, str, int]]]:
    """(taint node ids, partial flow ids, engine finding keys) listed in the orientation of `contexts`."""
    nodes, flows, engine = set(), set(), set()
    for c in contexts:
        nodes |= {n["id"] for n in c.taint_nodes}
        flows |= {f["flow_id"] for f in c.partial_flows}
        engine |= {_engine_key(f) for f in c.engine_findings}
    return nodes, flows, engine


def _node_info(t: Any) -> dict[str, Any]:
    return {
        "id": t.id, "role": t.role, "sub_kind": t.sub_kind, "path": t.location.path,
        "line": t.location.start_line, "snippet": t.snippet, "symbol_id": t.symbol_id,
        "confidence": t.confidence.value,
    }


def coverage_universe(
    db: CodeIndexDB, run: Any, slices: list[FeatureSlice]
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[tuple[str, str, str, int], dict[str, Any]]]:
    """What the whole-file (pre-redesign) prompts of `slices` exposed: every taint node in any slice file
    (the whole file was shown, symbol-less module-level nodes included), every partial flow and every
    engine finding those prompts listed."""
    nodes: dict[str, dict[str, Any]] = {}
    flows: dict[str, dict[str, Any]] = {}
    engine: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    paths = sorted({p for sl in slices for p in sl.file_paths})
    for p in paths:
        for t in db.taint_nodes(file=p):
            nodes.setdefault(t.id, _node_info(t))
    for sl in slices:
        for f in _partial_flows_info(db, sl):
            flows.setdefault(f["flow_id"], f)
    for e in _engine_findings_info(run, set(paths)):
        engine.setdefault(_engine_key(e), e)
    return nodes, flows, engine


def build_shared_sweep_contexts(
    db: CodeIndexDB, run: Any, slices: list[FeatureSlice], slice_contexts: list[SliceContext], *,
    redacted_root: Path, global_ctx: GlobalSecurityContext | None = None,
    max_tokens: int = SWEEP_DEFAULT_MAX_TOKENS,
) -> list[SliceContext]:
    """Coverage guarantee for module extracts: everything the whole-file (pre-redesign) prompts of
    `slices` exposed (coverage_universe) that `slice_contexts` + the Global Security Context no longer
    do — a taint node whose line no unit shows, a partial flow or engine finding no unit lists — goes into
    a shared-file sweep batch, adjudicated exactly once, as EXTRACTs (real line numbers) of just those
    lines ±3 plus their enclosing definition. Deterministic: same index + findings.jsonl -> same batches,
    so checkpoints resume cleanly."""
    stack_by_path: dict[str, str] = {}
    for sl in slices:
        for p in sl.file_paths:
            stack_by_path.setdefault(p, sl.stack.value)
    want_nodes, want_flows, want_engine = coverage_universe(db, run, slices)
    have_nodes, have_flows, have_engine = coverage_items(slice_contexts)
    shown = visible_lines(slice_contexts, global_ctx)
    miss_nodes = [
        n for nid, n in sorted(want_nodes.items())
        if nid not in have_nodes and (n["path"], n["line"]) not in shown
    ]
    miss_flows = [f for fid, f in sorted(want_flows.items()) if fid not in have_flows]
    miss_engine = [e for k, e in sorted(want_engine.items()) if k not in have_engine]
    if not (miss_nodes or miss_flows or miss_engine):
        return []

    # Group every missing item under one file (flows under their sink's file, else source's) and collect
    # the lines to show per file (a flow's two ends may live in different files).
    items_by_path: dict[str, dict[str, list[dict[str, Any]]]] = {}
    lines_by_path: dict[str, set[int]] = {}

    def show(path: str, line: int, symbol_id: str | None = None) -> None:
        sel = lines_by_path.setdefault(path, set())
        sel |= set(range(max(1, line - 3), line + 4))
        sym = db.symbol(symbol_id) if symbol_id else None
        if sym is not None and sym.location.path == path:
            end = sym.location.end_line or sym.location.start_line
            if end - sym.location.start_line + 1 <= MAX_DEF_LINES:
                sel |= set(range(sym.location.start_line, end + 1))

    for n in miss_nodes:
        items_by_path.setdefault(n["path"], {}).setdefault("taint_nodes", []).append(n)
        show(n["path"], n["line"], n["symbol_id"])
    for f in miss_flows:
        ends = [e for e in (f["sink"], f["source"]) if e is not None]
        if not ends:
            # Neither end resolved to a real location (both source_id/sink_id missing or unindexed) — this
            # partial flow can't be placed under any file, so it's dropped from the sweep entirely rather
            # than silently vanishing from the coverage guarantee.
            log.info("sast.shared_sweep.flow_unresolvable", flow_id=f.get("flow_id"))
            continue
        items_by_path.setdefault(ends[0]["path"], {}).setdefault("partial_flows", []).append(f)
        for e in ends:
            show(e["path"], e["line"])
    for e in miss_engine:
        items_by_path.setdefault(e["path"], {}).setdefault("engine_findings", []).append(e)
        show(e["path"], e["start_line"])

    @lru_cache(maxsize=None)
    def extract_for(path: str) -> SliceFile | None:
        fp = redacted_root / path
        if not fp.is_file():
            return None
        src = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        if not src:
            return None
        text = render_extract(path, src, lines_by_path.get(path, set()))
        return SliceFile(path=path, tokens=int(len(text) / CHARS_PER_TOKEN), text_numbered=text, extract=True)

    def flow_other_end_paths(path: str) -> list[str]:
        """Every OTHER file a partial flow whose home is `path` needs shown (its source and/or sink end
        living in a different file), de-duplicated but order-preserving."""
        out: list[str] = []
        for f in items_by_path[path].get("partial_flows", []):
            for e in (f["source"], f["sink"]):
                if e is not None and e["path"] != path and e["path"] not in out:
                    out.append(e["path"])
        return out

    batches: list[SliceContext] = []
    budget = max_tokens
    cur_paths: list[str] = []
    cur_tokens = 0

    def flush() -> None:
        if not cur_paths:
            return
        paths_in_batch = set(cur_paths)
        # extract files: the batch's own files plus any other file a flow end lives in
        for p in list(cur_paths):
            paths_in_batch.update(flow_other_end_paths(p))
        excluded = sorted(p for p in paths_in_batch if not (redacted_root / p).is_file())
        excluded_set = set(excluded)
        files = [sf for p in sorted(paths_in_batch) if (sf := extract_for(p)) is not None]

        # A home path whose own file isn't in redacted/ has no file in this (or any) batch to show its
        # lines from — listing its taint node / partial flow / engine finding anyway would point the
        # model at a citation with nothing behind it. Drop those items from the analysis set and note
        # (and log) them as excluded instead of listing them as reviewable.
        kept_paths = [p for p in cur_paths if p not in excluded_set]
        dropped_paths = [p for p in cur_paths if p in excluded_set]
        if dropped_paths:
            log.info(
                "sast.shared_sweep.items_excluded", batch=len(batches), paths=dropped_paths,
                reason="home file not in redacted analysis set",
            )

        notes = [SHARED_SWEEP_NOTE]
        if excluded:
            notes.append("excluded from AI analysis (not in redacted analysis set): " + ", ".join(excluded))
        i = len(batches)
        batches.append(SliceContext(
            slice_id=f"shared-sweep:{i}", name=f"Shared-file sweep {i}: lines no module reaches",
            stack=stack_by_path.get(cur_paths[0], "unknown"),
            taint_nodes=[n for p in kept_paths for n in items_by_path[p].get("taint_nodes", [])],
            partial_flows=[f for p in kept_paths for f in items_by_path[p].get("partial_flows", [])],
            engine_findings=[e for p in kept_paths for e in items_by_path[p].get("engine_findings", [])],
            files=files, est_tokens=sum(f.tokens for f in files), summary_notes=notes,
            excluded_files=excluded, max_tokens=max_tokens, sweep=True,
        ))

    cur_extra_included: set[str] = set()
    for path in sorted(items_by_path):
        sf = extract_for(path)
        t = sf.tokens if sf else 0
        # A flow's other-end file(s) are part of this batch's REAL size too (flush() adds them to
        # `files` regardless) — count whichever of them aren't already pulled into the current batch
        # before deciding whether `path` still fits, or a batch could silently exceed max_tokens once
        # those extra files are added after the fact.
        new_extras = [p for p in flow_other_end_paths(path) if p not in cur_extra_included]
        extra_tokens = sum((esf.tokens if (esf := extract_for(p)) else 0) for p in new_extras)
        total_t = t + extra_tokens
        if cur_paths and cur_tokens + total_t > budget:
            flush()
            cur_paths, cur_tokens, cur_extra_included = [], 0, set()
            new_extras = [p for p in flow_other_end_paths(path) if p not in cur_extra_included]
            extra_tokens = sum((esf.tokens if (esf := extract_for(p)) else 0) for p in new_extras)
            total_t = t + extra_tokens
        cur_paths.append(path)
        cur_tokens += total_t
        cur_extra_included.update(new_extras)
    flush()
    return batches


# ---------------------------------------------------------------- rendering


def _render_summary(ctx: SliceContext) -> str:
    lines: list[str] = [f"SLICE: {ctx.name} ({ctx.slice_id}) stack={ctx.stack}"]

    if ctx.routes:
        lines.append("Routes:")
        for r in ctx.routes:
            lines.append(
                f"  - {'/'.join(r['methods'])} {render_single_line(r['path'])} -> {render_single_line(r['handler'])} "
                f"(auth_required={r['auth_required']}, middleware={render_single_line(r['middleware'])}) "
                f"[{r['location']['path']}:{r['location']['start_line']}]"
            )
    if len(ctx.module_map) > 1 or any(not m["in_this_chunk"] for m in ctx.module_map):
        lines.append("Module security map (all endpoints of this module; compare them — a sibling missing a check the others have is a finding):")
        for m in ctx.module_map:
            chunk = "" if m["in_this_chunk"] else "  [body in another chunk — read_file if needed]"
            authz = ", ".join(m["authz"]) if m["authz"] else "no authorization call found"
            lines.append(f"  - {'/'.join(m['methods'])} {render_single_line(m['path'])} -> {render_single_line(m['handler'])} "
                         f"middleware={render_single_line(m['middleware'])} "
                         f"auth_required={m['auth_required']} authz: {authz}{chunk}")
    if ctx.lessons:
        lines.append("LESSONS FROM YOUR PAST DECISIONS (the user reviewed these; weigh them, re-check the code):")
        lines.extend(f"  {l}" for l in ctx.lessons)
    if ctx.handler_chain:
        lines.append("Handler chain:")
        for h in ctx.handler_chain:
            lines.append(f"  - [{h['kind']}] {h['qualified_name']} ({h['path']}:{h['start_line']})")
    if ctx.form_requests:
        lines.append("FormRequests:")
        for fr in ctx.form_requests:
            lines.append(f"  - {fr['qualified_name']} ({fr['path']}:{fr['start_line']}) rules={fr['rules']}")
    if ctx.models:
        lines.append("Models:")
        for m in ctx.models:
            lines.append(
                f"  - {m['qualified_name']} ({m['path']}:{m['start_line']}) "
                f"fillable={m['fillable']} guarded={m['guarded']}"
            )
    if ctx.views:
        lines.append("Views:")
        for v in ctx.views:
            lines.append(
                f"  - {v['qualified_name']} ({v['path']}:{v['start_line']}) "
                f"escaped={v['escaped_echos']} raw={v['raw_echos']}"
            )

    # Index/engine snippets are target text: each section is one untrusted block, snippets truncated first.
    if ctx.taint_nodes:
        lines.append("Taint nodes (by file):")
        by_path: dict[str, list[dict[str, Any]]] = {}
        for n in ctx.taint_nodes:
            by_path.setdefault(n["path"], []).append(n)
        body: list[str] = []
        for path in sorted(by_path):
            body.append(f"  file: {path}")
            for n in by_path[path]:
                body.append(
                    f"    [{n['role']}] id={n['id']} sub_kind={n['sub_kind']} line={n['line']} "
                    f"snippet={truncate_snippet(n['snippet'])!r}"
                )
        lines.append(wrap_untrusted("\n".join(body), source="index:taint-nodes"))

    if ctx.partial_flows:
        lines.append("Partial flows (give each a FlowVerdict):")
        body = []
        for f in ctx.partial_flows:
            src = f["source"] or {}
            sink = f["sink"] or {}
            body.append(
                f"  - flow_id={f['flow_id']} source={src.get('path')}:{src.get('line')} "
                f"{truncate_snippet(src.get('snippet') or '')!r} "
                f"-> sink={sink.get('path')}:{sink.get('line')} {truncate_snippet(sink.get('snippet') or '')!r} "
                f"(confidence={f['confidence']}, sanitized_by={f['sanitized_by']})"
            )
        lines.append(wrap_untrusted("\n".join(body), source="index:partial-flows"))

    if ctx.engine_findings:
        lines.append("Engine findings in this slice (cite in `corroborates` if you agree):")
        body = [
            f"  - fingerprint={ef['fingerprint']} engine={ef['engine']} rule={ef['rule_id']} "
            f"category={ef['category']} severity={ef['severity']} "
            f"{ef['path']}:{ef['start_line']} snippet={truncate_snippet(ef['snippet'])!r}"
            for ef in ctx.engine_findings
        ]
        lines.append(wrap_untrusted("\n".join(body), source="engine-findings"))

    for note in ctx.summary_notes:
        lines.append(f"NOTE: {note}")

    return "\n".join(lines)


def _render_files(ctx: SliceContext) -> str:
    parts = []
    for f in ctx.files:
        tag = ", excerpted" if f.excerpted else ", extract of shared file" if f.extract else ""
        parts.append(f"FILE: {f.path} ({f.tokens} tokens{tag})")
        parts.append(wrap_untrusted(f.text_numbered, source=f"file:{f.path}"))
    return "\n\n".join(parts)


def render_slice_prompt(ctx: SliceContext, global_ctx: GlobalSecurityContext | None = None) -> list[ChatMessage]:
    """system = compose_system_prompt(sast.md); optional second user message = the run's (byte-identical)
    GlobalSecurityContext text; last user message = this slice's own summary + cite instruction +
    untrusted-wrapped files. Hard-truncates only the module (last) user message to ctx.max_tokens*3.5
    chars if it would ever run over — the global context is sized once."""
    system_text = compose_system_prompt(load_prompt("sast.md"))
    user_text = "\n\n".join([_render_summary(ctx), CITE_INSTRUCTION, _render_files(ctx)])

    if ctx.max_tokens > 0:
        limit = int(ctx.max_tokens * CHARS_PER_TOKEN)
        if len(user_text) > limit:
            user_text = user_text[: max(0, limit - 32)] + "\n[... truncated to fit token budget]"

    msgs = [ChatMessage(role="system", content=system_text)]
    if global_ctx is not None and global_ctx.text:
        msgs.append(ChatMessage(role="user", content=global_ctx.text))
    msgs.append(ChatMessage(role="user", content=user_text))
    return msgs
