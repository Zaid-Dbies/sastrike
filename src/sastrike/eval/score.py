"""Ground-truth scoring.

Matching rule: a finding matches a ground-truth entry when the CATEGORY FAMILY agrees and the
location falls inside the entry's line range (±`slack`) in the entry's file OR in any of its
`also_accept` locations. Absence-of-guard bugs (IDOR, missing auth, missing rate limit, broken
access control) are legitimately reportable either at the route registration or at the handler that
lacks the guard, so location-only matching undercounts them — hence `also_accept`, and hence the
category check rather than an exact-line check.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sastrike.eval.families import FAMILIES, family

__all__ = [
    "FAMILIES",
    "Entry",
    "Score",
    "family",
    "load_findings",
    "load_ground_truth",
    "matches",
    "score",
]


@dataclass
class Entry:
    id: str
    is_vulnerable: bool
    category: str
    file: str
    lines: tuple[int, int]
    also_accept: list[tuple[str, tuple[int, int]]] = field(default_factory=list)
    severity: str | None = None
    title: str = ""
    held_out: bool = False  # a fixed answer-key subset, marked once in the key

    def locations(self) -> list[tuple[str, tuple[int, int]]]:
        return [(self.file, self.lines), *self.also_accept]


def load_ground_truth(path: str | Path) -> list[Entry]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    out = []
    for e in data["entries"]:
        # An answer key may legitimately record entries that have no source location: a challenge that
        # no static analyser could ever see (gameplay, runtime-only, data-not-code, a vulnerable
        # dependency), or one whose code we could not locate and refused to guess. Those are not
        # scoreable — they are excluded from the denominator here and counted separately by the
        # harness, which is the whole point of the detectable/not-detectable split.
        if e.get("statically_detectable") is False or e.get("unlocated") or not e.get("file"):
            continue
        alt = [(a["file"], (a["lines"][0], a["lines"][1])) for a in e.get("also_accept", [])]
        out.append(
            Entry(
                id=e["id"],
                is_vulnerable=bool(e["is_vulnerable"]),
                category=e["category"],
                file=e["file"],
                lines=(e["lines"][0], e["lines"][1]),
                also_accept=alt,
                severity=e.get("expected_severity"),
                title=e.get("title", ""),
                held_out=bool(e.get("held_out", False)),
            )
        )
    return out


def matches(finding: dict[str, Any], entry: Entry, *, slack: int = 3, require_category: bool = True) -> bool:
    if require_category and not (family(finding.get("category", "")) & family(entry.category)):
        return False
    path = finding["location"]["path"]
    line = finding["location"]["start_line"]
    end = finding["location"].get("end_line") or line
    for f, (lo, hi) in entry.locations():
        if path == f and line <= hi + slack and end >= lo - slack:
            return True
    return False


@dataclass
class Score:
    engine: str
    findings: int
    true_positives: int  # findings that match a vulnerable entry
    decoy_hits: int  # findings that match a decoy entry (false positives by construction)
    unmatched: int  # findings matching nothing in the ground truth (unknown: review by hand)
    found_ids: set[str] = field(default_factory=set)
    missed_ids: set[str] = field(default_factory=set)
    held_out_found: int = 0  # of the vulnerable HELD-OUT entries, how many this label found
    held_out_total: int = 0  # how many vulnerable entries in this key are held out at all

    @property
    def recall(self) -> float:
        n = len(self.found_ids) + len(self.missed_ids)
        return len(self.found_ids) / n if n else 0.0

    @property
    def held_out_recall(self) -> float | None:
        """Recall computed over ONLY the vulnerable entries marked `held_out: true` (a fixed answer-key
        subset, marked once in the key -- never read by anything in `research/`). `None` when this key has
        no held-out entries at all, distinct from `0.0` (every held-out entry was missed) -- a report
        must be able to tell "not measured" from "measured zero"."""
        return self.held_out_found / self.held_out_total if self.held_out_total else None

    @property
    def precision_strict(self) -> float:
        """Unmatched findings counted as false positives (pessimistic)."""
        return self.true_positives / self.findings if self.findings else 0.0

    @property
    def precision_known(self) -> float:
        """Only decoy hits counted as false positives (unmatched excluded — they need triage)."""
        d = self.true_positives + self.decoy_hits
        return self.true_positives / d if d else 0.0


def score(findings: list[dict], entries: list[Entry], *, engine: str = "all", slack: int = 3) -> Score:
    vulns = [e for e in entries if e.is_vulnerable]
    decoys = [e for e in entries if not e.is_vulnerable]
    tp = dec = unm = 0
    found: set[str] = set()
    for f in findings:
        hit_v = [e for e in vulns if matches(f, e, slack=slack)]
        if hit_v:
            tp += 1
            found.update(e.id for e in hit_v)
            continue
        if any(matches(f, e, slack=slack) for e in decoys):
            dec += 1
            continue
        unm += 1
    held_out_ids = {e.id for e in vulns if e.held_out}
    return Score(
        engine=engine,
        findings=len(findings),
        true_positives=tp,
        decoy_hits=dec,
        unmatched=unm,
        found_ids=found,
        missed_ids={e.id for e in vulns} - found,
        held_out_found=len(found & held_out_ids),
        held_out_total=len(held_out_ids),
    )


def load_findings(run_dir: str | Path, *, engine: str | None = None, statuses: set[str] | None = None) -> list[dict]:
    """Last record per finding id from findings.jsonl (the file is append-only)."""
    seen: dict[str, dict] = {}
    p = Path(run_dir) / "findings.jsonl"
    if not p.exists():
        return []
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        f = __import__("json").loads(line)
        seen[f["id"]] = f
    out = list(seen.values())
    if engine:
        out = [f for f in out if f["engine"] == engine]
    if statuses:
        out = [f for f in out if f["status"] in statuses]
    return out
