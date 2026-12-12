"""Index health: how much of the code graph the engines actually resolved, per stack.

The AI agents lean on `reaches()` / call edges; when call resolution is near zero (measured: 0 of ~720
PHP calls on one small Laravel app) every graph query silently returns nothing. This module MEASURES that from
the existing tables — it never tries to fix resolution — so the gap shows up in coverage.json and
`sastrike coverage` instead of hiding behind empty tool results.

Per stack (a file's stack from the `files` table; "unknown" when unset):
- calls_total    — references of kind call / new / static_access made from files of that stack
- calls_resolved — those with a resolved target_symbol_id
- resolved_pct   — 100 * resolved / total, one decimal (None when there are no calls)
- sources / sinks — taint nodes with that role in files of that stack
- flows           — flows whose sink sits in a file of that stack
"""

from __future__ import annotations

from typing import Any

from sastrike.logging import get_logger

log = get_logger(__name__)

CALL_KINDS = ("call", "new", "static_access")
LOW_RESOLUTION_PCT = 30.0
_UNKNOWN = "unknown"


def _empty() -> dict[str, Any]:
    return {"calls_total": 0, "calls_resolved": 0, "resolved_pct": None, "sources": 0, "sinks": 0, "flows": 0}


def index_health(db: Any) -> dict[str, dict[str, Any]]:
    """{stack: {calls_total, calls_resolved, resolved_pct, sources, sinks, flows}} from a CodeIndexDB."""
    conn = db.conn
    out: dict[str, dict[str, Any]] = {}

    def row(stack: str | None) -> dict[str, Any]:
        return out.setdefault(stack or _UNKNOWN, _empty())

    marks = ",".join("?" for _ in CALL_KINDS)
    for r in conn.execute(
        f"SELECT f.stack AS stack, COUNT(*) AS total, SUM(r.target_symbol_id IS NOT NULL) AS resolved "
        f"FROM refs r LEFT JOIN files f ON f.path = r.file WHERE r.kind IN ({marks}) GROUP BY f.stack",
        CALL_KINDS,
    ):
        entry = row(r["stack"])
        entry["calls_total"] += int(r["total"] or 0)
        entry["calls_resolved"] += int(r["resolved"] or 0)

    for r in conn.execute(
        "SELECT f.stack AS stack, t.role AS role, COUNT(*) AS n FROM taint_nodes t "
        "LEFT JOIN files f ON f.path = t.file WHERE t.role IN ('source', 'sink') GROUP BY f.stack, t.role"
    ):
        row(r["stack"])["sources" if r["role"] == "source" else "sinks"] += int(r["n"])

    for r in conn.execute(
        "SELECT f.stack AS stack, COUNT(*) AS n FROM flows fl "
        "LEFT JOIN taint_nodes t ON t.id = fl.sink_id "
        "LEFT JOIN files f ON f.path = COALESCE(t.file, fl.file) GROUP BY f.stack"
    ):
        row(r["stack"])["flows"] += int(r["n"])

    for entry in out.values():
        if entry["calls_total"]:
            entry["resolved_pct"] = round(100.0 * entry["calls_resolved"] / entry["calls_total"], 1)
    return dict(sorted(out.items()))


def low_resolution_stacks(health: dict[str, dict[str, Any]], threshold: float = LOW_RESOLUTION_PCT) -> list[str]:
    """Stacks with calls whose resolved_pct is below `threshold` — graph queries there are unreliable."""
    return [
        stack for stack, h in health.items()
        if h["resolved_pct"] is not None and h["resolved_pct"] < threshold
    ]


def warn_if_low(health: dict[str, dict[str, Any]], *, run_id: str | None = None) -> list[str]:
    low = low_resolution_stacks(health)
    for stack in low:
        h = health[stack]
        log.warning(
            "index.health.low_call_resolution", run_id=run_id, stack=stack, resolved_pct=h["resolved_pct"],
            calls_total=h["calls_total"], calls_resolved=h["calls_resolved"], threshold=LOW_RESOLUTION_PCT,
        )
    return low
