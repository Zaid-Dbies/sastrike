"""Global Security Context.

Built once per run and byte-identical in every AI request, so it forms the longest reusable prompt
prefix AND gives the model the whole app's route/auth map to compare a module against. For every
*shared* file (in more than `threshold` slices) it keeps only the lines the INDEX tagged as security-
relevant — route registrations, middleware definitions, guard/sanitizer/authz nodes, and same-file
definitions those lines call — never keyword matches: the decisive line of an authorization path often
contains none of the words 'auth', 'middleware' or 'authorize'.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

from sastrike.agents.boundary import wrap_untrusted
from sastrike.contracts.codeindex import FeatureSlice, Reference, ReferenceKind, Route
from sastrike.index.db import CodeIndexDB
from sastrike.index.slices import shared_files

CHARS_PER_TOKEN = 3.5
MAX_DEF_LINES = 40
_SECURITY_ROLES = {"guard", "sanitizer"}
HEADER = (
    "GLOBAL SECURITY CONTEXT — identical in every request of this run. Partial views of files shared by "
    "many modules: every route registration, middleware definition and guard/sanitizer/authorization "
    "line, with real line numbers. Sinks are NOT included here. Compare this module's endpoints against "
    "the rest of the app. Use read_file for any omitted line before relying on it."
)


class GlobalSecurityContext(BaseModel):
    text: str = ""
    files: list[str] = Field(default_factory=list)
    tokens: int = 0
    included: dict[str, list[list[int]]] = Field(default_factory=dict)


def _cached_routes(db: CodeIndexDB) -> list[Route]:
    """Per-db-instance cache for db.routes() — security_lines()/module_extract_lines() would otherwise
    re-scan the whole routes/refs tables once per shared file / per slice (O(files) or O(slices) full
    table scans), which is fine on a hand-seeded test index but takes minutes on a real one (e.g. Juice
    Shop: 23k refs x ~100 (slice, shared-file) pairs). Cached on the db object itself so it's shared
    across build_global_security_context() and build_slice_context() for the SAME db, and invalidated
    for free when a fresh CodeIndexDB is opened. Only routes/refs are cached — never db.middleware_list()
    or db.taint_nodes(), which some tests mutate between two calls on the same db."""
    cached = getattr(db, "_ctx_routes_cache", None)
    if cached is None:
        cached = db.routes()
        db._ctx_routes_cache = cached  # type: ignore[attr-defined]
    return cached


def _cached_all_references(db: CodeIndexDB) -> list[Reference]:
    cached = getattr(db, "_ctx_all_refs_cache", None)
    if cached is None:
        cached = db.all_references()
        db._ctx_all_refs_cache = cached  # type: ignore[attr-defined]
    return cached


def _span(start: int, end: int | None) -> set[int]:
    end = end or start
    if end - start + 1 > MAX_DEF_LINES:
        return {start}
    return set(range(start, end + 1))


def security_lines(db: CodeIndexDB, path: str) -> set[int]:
    lines: set[int] = set()
    for r in _cached_routes(db):
        if r.location.path == path:
            lines |= set(range(r.location.start_line, (r.location.end_line or r.location.start_line) + 1))
    for n in db.taint_nodes(file=path):
        if n.role in _SECURITY_ROLES or n.sub_kind == "authz_check":
            lines.add(n.location.start_line)
    for mw in db.middleware_list():
        sym = db.symbol(mw.symbol_id) if mw.symbol_id else None
        if sym is not None and sym.location.path == path:
            lines |= _span(sym.location.start_line, sym.location.end_line)
    # Same-file definitions called FROM a selected line (the authorize() -> checkOwnership() hop).
    for ref in _cached_all_references(db):
        if ref.kind != ReferenceKind.CALL or ref.location.path != path or ref.location.start_line not in lines:
            continue
        target = db.symbol(ref.target_symbol_id) if ref.target_symbol_id else None
        if target is not None and target.location.path == path:
            lines |= _span(target.location.start_line, target.location.end_line)
    return lines


def _ranges(included: set[int]) -> list[list[int]]:
    out: list[list[int]] = []
    for n in sorted(included):
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return out


def render_extract(path: str, lines: list[str], included: set[int]) -> str:
    valid = {n for n in included if 1 <= n <= len(lines)}
    ranges = _ranges(valid)
    body: list[str] = [
        f"EXTRACT  file: {path}  original_lines: {len(lines)}  included_lines: {len(valid)}",
        f"included_ranges: {ranges}",
    ]
    prev_hi = 0
    for lo, hi in ranges:
        if lo > prev_hi + 1:
            body.append(f"  …lines {prev_hi + 1}–{lo - 1} omitted…")
        body.extend(f"{n}| {lines[n - 1]}" for n in range(lo, hi + 1))
        prev_hi = hi
    if prev_hi < len(lines):
        body.append(f"  …lines {prev_hi + 1}–{len(lines)} omitted…")
    return "\n".join(body)


def build_global_security_context(
    db: CodeIndexDB, slices: list[FeatureSlice], redacted_root: Path, threshold: int = 3
) -> GlobalSecurityContext:
    parts: list[str] = []
    files: list[str] = []
    included: dict[str, list[list[int]]] = {}
    for path in sorted(shared_files(slices, threshold)):
        fp = redacted_root / path
        if not fp.is_file():
            continue  # not in the redacted analysis set
        src = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        sel = security_lines(db, path)
        if not src or not sel:
            continue
        extract = render_extract(path, src, sel)
        parts.append(wrap_untrusted(extract, source=f"file:{path}"))
        files.append(path)
        included[path] = _ranges({n for n in sel if 1 <= n <= len(src)})
    if not parts:
        return GlobalSecurityContext()
    text = HEADER + "\n\n" + "\n\n".join(parts)
    return GlobalSecurityContext(text=text, files=files, tokens=int(len(text) / CHARS_PER_TOKEN), included=included)
