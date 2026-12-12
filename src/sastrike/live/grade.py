"""Grade live verdicts against a GROUND-TRUTH answer key.

Uses sastrike.eval.score for location-based matching so fingerprint-named verdict files
can be matched to answer-key entries by file+line, not by LAB-xxx ID string.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sastrike.eval.score import Entry, load_ground_truth, matches


@dataclass
class GradeResult:
    proven: int
    missed: int
    false_alarms: int
    skipped: int
    total_real: int
    total_decoys: int


def load_answer_key(path: Path) -> list[Entry]:
    """Load and parse a GROUND-TRUTH.yaml; returns scoreable Entry objects."""
    return load_ground_truth(path)


def grade(
    entries: list[Entry],
    findings: list[dict[str, Any]],
    verdicts: dict[str, str],
) -> GradeResult:
    """Score live verdicts against answer-key entries.

    Args:
        entries:  Entry objects from load_ground_truth() — each has file+lines+category.
        findings: Finding dicts loaded from findings.jsonl (must have location.path,
                  location.start_line, category).
        verdicts: {fingerprint: verdict_string} from live/*.json verdict files.
    """
    # Build fingerprint → finding dict map for quick lookup
    fp_to_finding: dict[str, dict[str, Any]] = {f["fingerprint"]: f for f in findings if "fingerprint" in f}

    proven = missed = false_alarms = skipped = 0
    total_real = sum(1 for e in entries if e.is_vulnerable)
    total_decoys = sum(1 for e in entries if not e.is_vulnerable)

    for entry in entries:
        # Find all findings that match this entry by location+category
        matching_fps = [fp for fp, f in fp_to_finding.items() if matches(f, entry)]
        hit_verdict = next(
            (verdicts[fp] for fp in matching_fps if fp in verdicts),
            None,
        )

        if entry.is_vulnerable:
            if hit_verdict is None:
                missed += 1
                skipped += 1
            elif hit_verdict == "real":
                proven += 1
            else:
                missed += 1
        else:
            # decoy
            if hit_verdict is None:
                skipped += 1
            elif hit_verdict == "real":
                false_alarms += 1

    return GradeResult(
        proven=proven,
        missed=missed,
        false_alarms=false_alarms,
        skipped=skipped,
        total_real=total_real,
        total_decoys=total_decoys,
    )
