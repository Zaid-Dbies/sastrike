"""Deterministic ids for index entities so re-indexing is idempotent (see contracts/codeindex.py)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable


def _h(*parts: object) -> str:
    return hashlib.sha1("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:20]


def symbol_id(stack: object, file: str, kind: object, qualified_name: str, start_line: int) -> str:
    return _h("sym", stack or "", file, kind, qualified_name, start_line)


def node_id(file: str, line: int, col: int | None, role: str, sub_kind: str) -> str:
    return _h("node", file, line, col or 0, role, sub_kind)


def route_id(stack: object, methods: Iterable[str], path: str, file: str, line: int) -> str:
    return _h("route", stack, ",".join(sorted(m.upper() for m in methods)), path, file, line)


def edge_id(kind: object, from_id: str, to_id: str, file: str | None, line: int | None) -> str:
    return _h("edge", kind, from_id, to_id, file or "", line or 0)


def flow_id(source_id: str, sink_id: str, engine: object) -> str:
    return _h("flow", source_id, sink_id, engine)


def slice_id(stack: object, root_ids: Iterable[str]) -> str:
    return _h("slice", stack, ",".join(sorted(root_ids)))


def ref_id(kind: object, from_symbol_id: str | None, target_name: str, file: str, line: int) -> str:
    return _h("ref", kind, from_symbol_id or "", target_name, file, line)
