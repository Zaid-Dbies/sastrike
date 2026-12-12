"""Pluggable third-party finding importers for the eval harness (`sastrike.eval.harness`).

Every importer turns one tool's native output into the harness's common finding-dict shape — the same
shape `sastrike.eval.score.matches()` already expects (a plain dict with at least `category` and
`location: {path, start_line, end_line}`; `title`/`severity`/`status`/`engine`/`flow`/`cwe` are carried
through when the source has them, for the markdown report):

    {
        "category": "sqli",
        "location": {"path": "app/Http/Controllers/Foo.php", "start_line": 12, "end_line": None},
        "title": "...", "severity": "high", "status": "reported", "engine": "other-tool",
        "cwe": None, "flow": [],
    }

Each importer is registered by name in `IMPORTERS`. Adding a new tool means writing one function with
this signature and adding one line to `IMPORTERS` — the harness never special-cases a tool by name.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------------------------- sastrike


def import_sastrike(path: Path, *, engine: str | None = None) -> list[dict[str, Any]]:
    """A Sastrike run's `findings.jsonl` — either `path` itself is the run directory, or `path` is (or
    is inside) the directory holding `findings.jsonl` directly (e.g.
    `runs/<id>/compare/<model>/findings.jsonl`, as produced by `eval.model_compare`).

    Last record per finding id (the file is append-only — a finding can go candidate -> validated ->
    approved as separate lines with the same id). Only what the USER sees is scored — a
    finding whose latest status is validated / approved / confirmed-dynamic. Candidate, unverified,
    dropped, rejected (Auditor/human false positive) and false-positive-dynamic findings are excluded:
    a bug the pipeline tells the user is not real must not count as "found".
    """
    from sastrike.eval.score import load_findings

    run_dir = path.parent if path.is_file() else path
    return load_findings(run_dir, engine=engine, statuses=set(USER_VISIBLE_STATUSES))


# Latest-status values that make a Sastrike finding part of the user-visible inventory eval scores.
USER_VISIBLE_STATUSES = ("validated", "approved", "confirmed-dynamic")


# --------------------------------------------------------------------------------------------- sarif


def _sarif_driver_name(path: Path) -> str:
    """Best-effort `runs[0].tool.driver.name` straight out of the raw JSON — used only to label the
    returned findings' `engine` field with the real tool name; never raises."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        runs = doc.get("runs") or []
        if runs:
            return ((runs[0].get("tool") or {}).get("driver") or {}).get("name") or ""
    except (OSError, ValueError):
        pass
    return ""


def import_sarif(path: Path, *, target_root: Path | None = None, engine: str | None = None) -> list[dict[str, Any]]:
    """Any SARIF 2.1.0 file (e.g. a third-party SAST tool's export) — reuses `engine.sarif.parse_sarif`,
    the same parser Sastrike uses for its own deterministic engines' output.

    `contracts.finding.Engine` has no generic "external tool" member, so `parse_sarif` is called with a
    placeholder valid member purely to satisfy `Finding`'s validation; each returned dict's `engine` key
    is then overwritten with the caller-supplied `engine`, or the SARIF's own `tool.driver.name`, or
    "sarif" as a last resort — the placeholder is never what ends up in the returned findings, so the
    report attributes them to the real tool, not to "opengrep".
    """
    from sastrike.contracts.finding import Engine
    from sastrike.engine.sarif import parse_sarif

    root = target_root or Path(path).parent
    real_engine = engine or _sarif_driver_name(Path(path)) or "sarif"
    findings, _flows, _nodes, _edges = parse_sarif(
        Path(path), engine=Engine.OPENGREP, target_root=root, run_id="eval-import"
    )
    out = []
    for f in findings:
        d = f.model_dump(mode="json")
        d["engine"] = real_engine
        out.append(d)
    return out


# --------------------------------------------------------------------------------------------- registry

IMPORTERS: dict[str, Any] = {
    "sastrike": import_sastrike,
    "sarif": import_sarif,
}
