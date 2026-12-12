"""Eval harness: wires ground-truth scoring (`sastrike.eval.score`) and pluggable
third-party importers (`sastrike.eval.importers`) into one `evaluate()` call that scores any number of
labelled finding sources — a Sastrike run, an external tool's export, a SARIF file — against a target's
`GROUND-TRUTH.yaml` and returns an `EvalReport`. `sastrike.eval.report_eval` renders it to markdown;
`sastrike.cli`'s `sastrike eval` command builds the `RunRef`s from CLI flags and calls this module.

Findings are DEDUPED to root causes before counting by default (`evaluate(..., dedupe=True)`) — a tool
reporting the same bug three times must not outscore one reporting it once.
`report/inventory.py:collapse_duplicates` already does this for real `Finding` objects, but it
requires `Finding.engine` to be a member of `contracts.finding.Engine`, which an external tool's engine
name ("other-tool", "gpt-5.4") is not. `dedupe_findings()` below is a thin wrapper reproducing the
SAME grouping key (path, category family, ~7-line window) directly over the common finding-dict shape,
rather than editing `report/inventory.py` to accept a string engine.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sastrike.eval import importers
from sastrike.eval.families import family_name
from sastrike.eval.report_compare import build_matrix, classify_findings
from sastrike.eval.score import Entry, Score, load_ground_truth, score

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_TARGETS_DIR = REPO_ROOT / "targets"

# Same root-cause window `report/inventory.py:collapse_duplicates` and `agents/clusters.py` use.
WINDOW_LINES = 7


# --------------------------------------------------------------------------------------------- targets


class TargetSpec(BaseModel):
    name: str
    path: str
    ground_truth: str
    stacks: list[str] = Field(default_factory=list)
    notes: str = ""


def _target_spec_from_dir(target_dir: Path) -> TargetSpec | None:
    gt_path = target_dir / "GROUND-TRUTH.yaml"
    if not gt_path.is_file():
        return None
    stacks: list[str] = []
    try:
        from sastrike.target.stack_detect import detect_stacks

        stacks = [s.stack.value for s in detect_stacks(target_dir)]
    except Exception:  # noqa: BLE001 - listing targets must never fail because a target's code is odd
        stacks = []
    notes = ""
    try:
        import yaml

        data = yaml.safe_load(gt_path.read_text(encoding="utf-8")) or {}
        notes = str(data.get("generated_for") or "")
    except Exception:  # noqa: BLE001 - a malformed GROUND-TRUTH.yaml still gets listed, just without notes
        notes = ""
    return TargetSpec(name=target_dir.name, path=str(target_dir), ground_truth=str(gt_path), stacks=stacks, notes=notes)


def list_targets(targets_dir: str | Path = DEFAULT_TARGETS_DIR) -> list[TargetSpec]:
    """Every `targets/*/GROUND-TRUTH.yaml` on disk, as a `TargetSpec` — backs `sastrike eval targets`."""
    root = Path(targets_dir)
    if not root.is_dir():
        return []
    out = []
    for child in sorted(root.iterdir()):
        if not child.is_dir():
            continue
        spec = _target_spec_from_dir(child)
        if spec is not None:
            out.append(spec)
    return out


def load_target_spec(name: str, targets_dir: str | Path = DEFAULT_TARGETS_DIR) -> TargetSpec:
    spec = _target_spec_from_dir(Path(targets_dir) / name)
    if spec is None:
        known = ", ".join(t.name for t in list_targets(targets_dir)) or "(none found)"
        raise ValueError(f"no targets/{name}/GROUND-TRUTH.yaml found (known targets: {known})")
    return spec


# --------------------------------------------------------------------------------------------- collect


class RunRef(BaseModel):
    """One labelled finding source to score. `kind` is an importer key registered in
    `sastrike.eval.importers.IMPORTERS` ("sastrike", "sarif", ...) — adding a new
    tool never requires a new field here, only a new importer.
    """

    label: str
    kind: str
    run_dir: str | None = None  # kind="sastrike": a run directory, OR the directory/file holding findings.jsonl
    findings_file: str | None = None  # any other kind: path to the tool's native export
    engine_filter: str | None = None  # kind="sastrike" only: restrict to one Finding.engine value
    target_root: str | None = None  # kind="sarif" only: filled in from the TargetSpec by evaluate() if unset
    note: str = ""  # shown verbatim in the report next to this label (e.g. a partial-run caveat)


def collect(ref: RunRef) -> list[dict[str, Any]]:
    """Runs the importer named by `ref.kind` and returns its findings in the common finding-dict shape
    (see `sastrike.eval.importers`)."""
    fn = importers.IMPORTERS.get(ref.kind)
    if fn is None:
        raise ValueError(f"RunRef {ref.label!r}: no importer registered for kind={ref.kind!r} (known: {sorted(importers.IMPORTERS)})")

    if ref.kind == "sastrike":
        path = ref.run_dir or ref.findings_file
        if not path:
            raise ValueError(f"RunRef {ref.label!r}: kind='sastrike' requires run_dir or findings_file")
        return fn(Path(path), engine=ref.engine_filter)

    path = ref.findings_file or ref.run_dir
    if not path:
        raise ValueError(f"RunRef {ref.label!r}: kind={ref.kind!r} requires findings_file")
    if ref.kind == "sarif":
        return fn(Path(path), target_root=Path(ref.target_root) if ref.target_root else None)
    return fn(Path(path))


# --------------------------------------------------------------------------------------------- dedupe


def dedupe_findings(findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """One row per ROOT CAUSE, not per engine/tool that reported it — same grouping key as
    `report/inventory.py:collapse_duplicates` (path, category family, ~`WINDOW_LINES`-line window), but
    over the common finding-dict shape so it works for external tools whose "engine" isn't a
    `contracts.finding.Engine` member (see module docstring).

    Within a group, prefers the member with the richest `flow` (a real taint chain beats a bare sink
    report), tie-broken toward an `ai-sast`-engine member. Returns (canonical findings, {canonical
    finding's "path:line" -> every distinct engine/tool value collapsed into it}).
    """
    groups: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for f in findings:
        loc = f.get("location") or {}
        path = loc.get("path", "")
        line = loc.get("start_line", 0) or 0
        key = (path, family_name(f.get("category", "")), line // WINDOW_LINES)
        groups.setdefault(key, []).append(f)

    canon: list[dict[str, Any]] = []
    merged: dict[str, list[str]] = {}
    for members in groups.values():
        head = max(members, key=lambda f: (len(f.get("flow") or []), f.get("engine") == "ai-sast"))
        canon.append(head)
        head_loc = head.get("location") or {}
        merge_key = f"{head_loc.get('path', '')}:{head_loc.get('start_line', '')}"
        merged[merge_key] = sorted({str(m.get("engine", "?")) for m in members})
    return canon, merged


def _auto_note_for_sastrike(resolved_run_dir: Path) -> str:
    """Best-effort caveat for a Sastrike-native finding source that is a partial `eval.model_compare` leg
    (`runs/<id>/compare/<model>/`, with its own `summary.json`): surfaces how much of the run it
    actually covers, since a partial leg's low recall is a scope artifact, not necessarily a weaker
    model/engine. Returns "" (no caveat) for an ordinary full run or if summary.json is missing/unreadable
    — this must never raise, it only adds context to the report."""
    summary_path = resolved_run_dir / "summary.json"
    if not summary_path.is_file():
        return ""
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    slices_requested = summary.get("slices")
    slices_run = summary.get("slices_run")
    if slices_requested is None or slices_run is None:
        return ""
    parts = [f"{slices_run}/{slices_requested} requested slices actually completed"]
    if summary.get("budget_paused"):
        parts.append("budget paused mid-run")
    if resolved_run_dir.parent.name == "compare":
        checkpoint_path = resolved_run_dir.parent.parent / "checkpoint.json"
        if checkpoint_path.is_file():
            try:
                data = json.loads(checkpoint_path.read_text(encoding="utf-8"))
                total_slices = sum(
                    1
                    for u in data.get("completed_units", [])
                    if u.startswith("ai-sast:")
                    and not u.split(":", 1)[1].startswith(("sweep:", "shared-sweep:"))
                )
                if total_slices:
                    parts.append(f"of {total_slices} total ai-sast slices in the original run")
            except (OSError, ValueError):
                pass
    return "; ".join(parts)


# --------------------------------------------------------------------------------------------- evaluate


@dataclass
class EvalReport:
    target: TargetSpec
    entries: list[Entry]
    labels: list[str]
    label_kind: dict[str, str]
    label_note: dict[str, str]
    raw_counts: dict[str, int]  # findings before dedupe, per label
    dedup_counts: dict[str, int]  # findings after dedupe (or == raw_counts if dedupe=False), per label
    scores: dict[str, Score]
    unmatched: dict[str, list[dict[str, Any]]]  # "needs triage": matched neither a vuln nor a decoy
    matrix: list[dict[str, Any]]  # one row per in-scope vulnerable GT entry, one bool column per label
    diff: dict[tuple[str, str], dict[str, list[str]]]  # (label_a, label_b) -> {both, a_only, b_only} GT ids
    per_engine: dict[str, dict[str, Score]]  # label -> engine -> Score, only for kind="sastrike" labels
    dedupe: bool


def evaluate(refs: list[RunRef], target: TargetSpec, *, dedupe: bool = True) -> EvalReport:
    entries = load_ground_truth(target.ground_truth)

    labels: list[str] = []
    label_kind: dict[str, str] = {}
    label_note: dict[str, str] = {}
    raw_counts: dict[str, int] = {}
    dedup_counts: dict[str, int] = {}
    scores: dict[str, Score] = {}
    unmatched: dict[str, list[dict[str, Any]]] = {}
    found_ids_by_label: dict[str, set[str]] = {}
    per_engine: dict[str, dict[str, Score]] = {}

    for ref in refs:
        if ref.kind == "sarif" and not ref.target_root:
            ref = ref.model_copy(update={"target_root": target.path})

        raw = collect(ref)
        used, _merged = dedupe_findings(raw) if dedupe else (raw, {})

        labels.append(ref.label)
        label_kind[ref.label] = ref.kind
        note = ref.note
        if not note and ref.kind == "sastrike":
            sastrike_path = Path(ref.run_dir or ref.findings_file)  # type: ignore[arg-type]
            resolved_dir = sastrike_path.parent if sastrike_path.is_file() else sastrike_path
            note = _auto_note_for_sastrike(resolved_dir)
        label_note[ref.label] = note
        raw_counts[ref.label] = len(raw)
        dedup_counts[ref.label] = len(used)

        sc = score(used, entries, engine=ref.label)
        scores[ref.label] = sc
        found_ids_by_label[ref.label] = sc.found_ids
        _tp, _decoy, um, _found = classify_findings(used, entries)
        unmatched[ref.label] = um

        if ref.kind == "sastrike":
            engines_present = sorted({str(f.get("engine", "?")) for f in raw})
            per_engine[ref.label] = {}
            for eng in engines_present:
                eng_raw = [f for f in raw if str(f.get("engine")) == eng]
                eng_used = dedupe_findings(eng_raw)[0] if dedupe else eng_raw
                per_engine[ref.label][eng] = score(eng_used, entries, engine=eng)

    matrix = build_matrix(entries, found_ids_by_label)

    diff: dict[tuple[str, str], dict[str, list[str]]] = {}
    for i, a in enumerate(labels):
        for b in labels[i + 1 :]:
            fa, fb = found_ids_by_label[a], found_ids_by_label[b]
            diff[(a, b)] = {
                "both": sorted(fa & fb),
                f"{a}_only": sorted(fa - fb),
                f"{b}_only": sorted(fb - fa),
            }

    return EvalReport(
        target=target,
        entries=entries,
        labels=labels,
        label_kind=label_kind,
        label_note=label_note,
        raw_counts=raw_counts,
        dedup_counts=dedup_counts,
        scores=scores,
        unmatched=unmatched,
        matrix=matrix,
        diff=diff,
        per_engine=per_engine,
        dedupe=dedupe,
    )
