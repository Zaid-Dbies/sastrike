"""resolve_references: binds Reference.target_name to a Symbol.id where possible.

Resolution order (first match wins):
  1. exact qualified-name match (target_name already looks fully qualified)
  2. import-alias expansion: the reference's enclosing file imported a name that matches, so the
     import's qualified target is tried
  3. same-namespace / same-file: try prefixing with the enclosing symbol's namespace/file scope
  4. unique simple-name match: exactly one symbol in the index has this simple name
  5. else left unresolved (target_symbol_id stays None)

Static calls like `Foo::bar` are resolved by first resolving `Foo` (via the same order) to a class
symbol, then locating a METHOD/FUNCTION symbol named `bar` with that class as parent.
"""

from __future__ import annotations

from sastrike.contracts.codeindex import Reference, ReferenceKind, Symbol, SymbolKind
from sastrike.index.db import CodeIndexDB
from sastrike.logging import get_logger

log = get_logger(__name__)


def _simple_name(qualified_or_name: str) -> str:
    name = qualified_or_name
    for sep in ("::", "\\", ".", "/"):
        if sep in name:
            name = name.rsplit(sep, 1)[-1]
    return name


class _FileImportMap:
    """Per-file map of local alias -> best-effort qualified target, built from Reference(kind=IMPORT)."""

    def __init__(self) -> None:
        self.by_alias: dict[str, str] = {}

    def add(self, ref: Reference) -> None:
        alias = ref.args_summary or _simple_name(ref.target_name)
        self.by_alias[alias] = ref.target_name
        self.by_alias[_simple_name(ref.target_name)] = ref.target_name


def resolve_references(db: CodeIndexDB) -> dict[str, int]:
    refs = db.all_references()
    if not refs:
        return {"resolved": 0, "unresolved": 0}

    # index symbols for fast lookup
    all_symbols: list[Symbol] = db.symbols()
    by_qn: dict[str, Symbol] = {s.qualified_name: s for s in all_symbols}
    by_simple: dict[str, list[Symbol]] = {}
    for s in all_symbols:
        by_simple.setdefault(s.name, []).append(s)
    symbol_by_id: dict[str, Symbol] = {s.id: s for s in all_symbols}

    # build per-file import maps from IMPORT references
    import_maps: dict[str, _FileImportMap] = {}
    for r in refs:
        if r.kind == ReferenceKind.IMPORT:
            fm = import_maps.setdefault(r.location.path, _FileImportMap())
            fm.add(r)

    def enclosing_symbol(ref: Reference) -> Symbol | None:
        return symbol_by_id.get(ref.from_symbol_id) if ref.from_symbol_id else None

    def file_namespace(path: str) -> str | None:
        # namespace/module prefix of any symbol declared in this file, longest common qname prefix
        candidates = [s.qualified_name for s in all_symbols if s.location.path == path]
        if not candidates:
            return None
        # heuristic: the module-level symbol qualified name minus its own name
        shortest = min(candidates, key=len)
        for sep in ("::", "."):
            if sep in shortest:
                return shortest.rsplit(sep, 1)[0]
        return None

    def resolve_name(name: str, ref: Reference) -> Symbol | None:
        # 1. exact qualified match
        if name in by_qn:
            return by_qn[name]
        # 2. import alias expansion
        fm = import_maps.get(ref.location.path)
        if fm is not None:
            alias = name.split("::", 1)[0].split(".", 1)[0].lstrip("$")
            target = fm.by_alias.get(alias) or fm.by_alias.get(name)
            if target is not None:
                if target in by_qn:
                    return by_qn[target]
                # target may be a class; if name had a member suffix, try target::member
                if "::" in name:
                    member = name.split("::", 1)[1]
                    candidate = f"{target}::{member}"
                    if candidate in by_qn:
                        return by_qn[candidate]
                simple = _simple_name(target)
                matches = by_simple.get(simple)
                if matches and len(matches) == 1:
                    return matches[0]
        # 3. same-namespace / same-file
        ns = file_namespace(ref.location.path)
        if ns:
            for sep in ("::", "."):
                candidate = f"{ns}{sep}{_simple_name(name)}"
                if candidate in by_qn:
                    return by_qn[candidate]
        # 4. unique simple-name match
        simple = _simple_name(name)
        matches = by_simple.get(simple)
        if matches and len(matches) == 1:
            return matches[0]
        return None

    resolved = 0
    unresolved = 0
    updated: list[Reference] = []

    for ref in refs:
        if ref.kind == ReferenceKind.IMPORT:
            continue  # imports themselves aren't "resolved" to a symbol
        target_symbol: Symbol | None = None

        if "::" in ref.target_name and ref.kind in (ReferenceKind.CALL, ReferenceKind.STATIC_ACCESS):
            class_part, method_part = ref.target_name.split("::", 1)
            method_part = method_part.split("(")[0].strip()
            class_sym = resolve_name(class_part, ref)
            if class_sym is not None:
                for s in all_symbols:
                    if s.parent_id == class_sym.id and s.name == method_part and s.kind in (
                        SymbolKind.METHOD, SymbolKind.FUNCTION,
                    ):
                        target_symbol = s
                        break
        else:
            target_symbol = resolve_name(ref.target_name, ref)

        if target_symbol is not None:
            resolved += 1
            updated.append(ref.model_copy(update={"target_symbol_id": target_symbol.id}))
        else:
            unresolved += 1

    if updated:
        db.upsert_references(updated)

    log.info("resolver.done", resolved=resolved, unresolved=unresolved)
    return {"resolved": resolved, "unresolved": unresolved}
