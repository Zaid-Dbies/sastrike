"""Deterministic FINDINGS-INVENTORY.md renderer.

The model (`agents/report.py`, `ReportResult`) supplies only `headline` / `what_happens` /
`why_it_matters` / `how_to_fix` / `references` per finding, plus one `executive_summary`. Everything
else here — the spend table, the findings table, evidence/flow/CWE/OWASP/CVSS/fingerprint per finding,
and the "not verified" / "rejected" sections — is rendered straight from `Finding` data, so re-running
against the same `(findings, report)` pair always produces byte-identical section content (the header's
date line is the only part that changes run to run).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sastrike.agents.clusters import category_family
from sastrike.agents.schemas import ReportItem, ReportResult
from sastrike.contracts.finding import Engine, Finding, FindingStatus, Severity
from sastrike.kb.labels import memory_label, memory_marker

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def _cell(value: object) -> str:
    """One markdown table cell: single line, and a literal `|` can't split the row into extra columns."""
    return str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _sort_key(f: Finding) -> tuple[int, str, int, str]:
    return (_SEVERITY_ORDER.get(f.severity, 9), f.location.path, f.location.start_line, f.fingerprint)


def _engines_str(f: Finding, merged: dict[str, list[str]] | None = None) -> str:
    """Every producer that reported this root cause — its own engine, the Auditor's `corroborated_by`,
    and any engine whose duplicate finding was collapsed into this one by `collapse_duplicates`."""
    engines: set[str] = {str(f.engine)}
    engines |= {str(e) for e in f.corroborated_by}
    if merged:
        engines |= set(merged.get(f.fingerprint, []))
    return ", ".join(sorted(engines))


def _spend_table(run: Any) -> str:
    totals = run.telemetry.totals() if hasattr(run, "telemetry") else {"by_agent": {}, "total_usd": 0.0}
    by_agent: dict[str, float] = totals.get("by_agent", {})
    lines = ["| Agent | USD |", "|---|---|"]
    for agent in sorted(by_agent):
        lines.append(f"| {agent} | ${by_agent[agent]:.4f} |")
    lines.append(f"| **Total** | ${totals.get('total_usd', 0.0):.4f} |")
    return "\n".join(lines)


def _header(run: Any, findings_count: int) -> str:
    manifest = run.manifest
    mode = manifest.mode.value if hasattr(manifest.mode, "value") else str(manifest.mode)
    date = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Sastrike Findings Inventory",
        "",
        f"- **Target:** {manifest.target_name} (`{manifest.target_root}`)",
        f"- **Run ID:** {run.run_id}",
        f"- **Date:** {date}",
        f"- **Mode:** {mode}",
        f"- **Findings considered:** {findings_count}",
        "",
        "## Spend by agent",
        "",
        _spend_table(run),
        "",
    ]
    return "\n".join(lines)


def _kb_label(f: Finding) -> str:
    """Memory: suffix for a finding the KB filter (kb/filter.py) already labelled, so the
    human reading the report sees what they decided last time (see kb/labels.py). Rows here are
    APPROVED, so a "you rejected this before" label also says the user approved it this time."""
    label = memory_label(memory_marker(f.extra), approved_now=f.status == FindingStatus.APPROVED)
    return f" — {label}" if label else ""


def _summary_table(approved: list[Finding], items: dict[str, ReportItem], merged: dict[str, list[str]] | None = None) -> str:
    lines = [
        "| # | Severity | Headline | Location | Status | Confidence | Engines |",
        "|---|---|---|---|---|---|---|",
    ]
    for i, f in enumerate(approved, start=1):
        item = items.get(f.fingerprint)
        headline = (item.headline if item else f.title) + _kb_label(f)
        loc = f"{f.location.path}:{f.location.start_line}"
        lines.append(
            f"| {i} | {f.severity.value} | {_cell(headline)} | `{_cell(loc)}` | {f.status.value} | "
            f"{f.confidence.value} | {_engines_str(f, merged)} |"
        )
    return "\n".join(lines)


def _detail_section(i: int, f: Finding, item: ReportItem | None, merged: dict[str, list[str]] | None = None) -> str:
    headline = (item.headline if item else f.title) + _kb_label(f)
    what_happens = item.what_happens if item else f.description
    why_it_matters = item.why_it_matters if item else "(not provided)"
    how_to_fix = item.how_to_fix if item else "(not provided)"
    references = item.references if item else []

    lines = [f"### {i}. {headline} — {f.severity.value.upper()}", "", what_happens, ""]
    lines.append(f"**Why it matters:** {why_it_matters}")
    lines.append("")
    lines.append(f"**How to fix:** {how_to_fix}")
    lines.append("")
    lines.append("**Evidence**")
    lines.append(f"- Location: `{f.location.path}:{f.location.start_line}`")
    lines.append(f"- Sink snippet: `{f.snippet}`")
    if f.flow:
        lines.append("- Flow:")
        for step in f.flow:
            note = f"  _({step.note})_" if step.note else ""
            lines.append(f"  - `{step.location.path}:{step.location.start_line}`  {step.snippet}{note}")
    cwe = f.cwe or "-"
    owasp = f.owasp_2021 or "-"
    cvss = f"{f.cvss.vector} ({f.cvss.base_score})" if f.cvss else "-"
    lines.append(f"- CWE: {cwe} · OWASP: {owasp} · CVSS: {cvss}")
    lines.append(f"- Reported by: {_engines_str(f, merged)}")
    lines.append(f"- Fingerprint: `{f.fingerprint}`")
    live_verdict = f.extra.get("live_verdict")
    if live_verdict:
        live_reason = f.extra.get("live_reason", "")
        lines.append(f"- Live check: {live_verdict} — {live_reason}")
    if references:
        lines.append(f"- References: {', '.join(references)}")
    lines.append("")
    return "\n".join(lines)


def _not_verified_section(unverified: list[Finding]) -> str:
    lines = ["## Not verified", ""]
    if not unverified:
        lines.append("_Nothing outstanding._")
        return "\n".join(lines) + "\n"
    lines.append(
        "Sastrike could not fully confirm these without further (manual or dynamic) review — silence "
        "elsewhere in this report does not mean these are safe."
    )
    lines.append("")
    lines.append("| Severity | Title | Location | Reason | Note |")
    lines.append("|---|---|---|---|---|")
    for f in unverified:
        reason = f.extra.get("audit_verdict", "unverified")
        loc = f"{f.location.path}:{f.location.start_line}"
        lines.append(
            f"| {f.severity.value} | {_cell(f.title)} | `{_cell(loc)}` | {_cell(reason)} | {_cell(f.validation_note or '')} |"
        )
    lines.append("")
    return "\n".join(lines)


def _rejected_section(rejected: list[Finding]) -> str:
    lines = ["## Rejected as false positive", ""]
    if not rejected:
        lines.append("_None._")
        return "\n".join(lines) + "\n"
    lines.append("| Title | Location | Reason |")
    lines.append("|---|---|---|")
    for f in rejected:
        loc = f"{f.location.path}:{f.location.start_line}"
        lines.append(f"| {_cell(f.title)} | `{_cell(loc)}` | {_cell(f.validation_note or '')} |")
    lines.append("")
    return "\n".join(lines)


def _hidden_section(hidden: list[Finding], project: str) -> str:
    """Memory: findings the KB filter (kb/filter.py) hid because the user already rejected
    this exact fingerprint on unchanged code. Listed separately from the ordinary "Rejected as false
    positive" appendix so a fresh REJECTED-this-run decision isn't confused with a memory replay."""
    lines = ["## Hidden — you rejected these before", ""]
    if not hidden:
        lines.append("_None._")
        return "\n".join(lines) + "\n"
    lines += [
        (
            f"_{len(hidden)} finding(s) matched a decision you made earlier and their code has not changed. "
            "They are not in the list above. To see one again, run "
            f"`sastrike kb forget <fingerprint> --project {project}`._"
        ),
        "",
        "| Fingerprint | Severity | Title | Location | You decided | Your note |",
        "|---|---|---|---|---|---|",
    ]
    for f in hidden:
        kb = f.extra.get("kb", {})
        decided_at = kb.get("decided_at") or ""
        try:
            decided_date = datetime.fromisoformat(decided_at).strftime("%Y-%m-%d") if decided_at else "-"
        except ValueError:
            decided_date = decided_at
        loc = f"{f.location.path}:{f.location.start_line}"
        lines.append(
            f"| `{f.fingerprint}` | {f.severity.value} | {_cell(f.title)} | `{_cell(loc)}` | "
            f"{_cell(decided_date)} | {_cell(kb.get('note') or '')} |"
        )
    lines.append("")
    return "\n".join(lines)


def collapse_duplicates(findings: list[Finding]) -> tuple[list[Finding], dict[str, list[str]]]:
    """One row per ROOT CAUSE, not per engine that spotted it.

    Two engines flagging the same sink is corroboration, not two problems — printing both is the noise
    that makes people stop reading a security report. We collapse here, in code, rather than trusting
    the Auditor to have set `duplicate_of`: the Auditor can fail to enumerate duplicates (it did on the
    first real run), and the report is the last place that mistake is still cheap to fix.

    Returns (canonical findings, {canonical fingerprint: [every engine that reported it]}).
    """
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        key = (f.location.path, category_family(f.category), f.location.start_line // 7)
        groups.setdefault(key, []).append(f)
    canon: list[Finding] = []
    engines: dict[str, list[str]] = {}
    for members in groups.values():
        # Prefer a deterministic engine's location (it points at the exact sink), then the richest flow.
        members = sorted(members, key=lambda f: (f.engine == Engine.AI_SAST, -len(f.flow), f.fingerprint))
        head = max(members, key=lambda f: (len(f.flow), f.engine == Engine.AI_SAST))
        canon.append(head)
        engines[head.fingerprint] = sorted({str(m.engine) for m in members})
    return canon, engines


def render_inventory(run: Any, findings: list[Finding], report: ReportResult) -> str:
    """Writes `run_dir/FINDINGS-INVENTORY.md` and returns the markdown text. `findings` may be every
    finding the run produced, any status — this function does its own bucketing (APPROVED -> main
    table + detail sections matched by fingerprint against `report.items`; UNVERIFIED -> "not
    verified"; REJECTED -> the false-positive appendix; anything else is ignored, since only those
    three statuses should ever reach the report phase)."""
    approved_all = [f for f in findings if f.status == FindingStatus.APPROVED]
    approved_canon, merged_engines = collapse_duplicates(approved_all)
    # Credit every engine that reported the same bug, whatever the status of its own record. An approval
    # marks one record per fingerprint as approved; another engine's record of the same bug (typically
    # the AI agent's, when a static engine found it too) stays "validated" and would otherwise go
    # uncredited, making it look as if that engine had found nothing.
    for f in findings:
        if f.fingerprint in merged_engines and f.status != FindingStatus.REJECTED:
            seen = set(merged_engines[f.fingerprint]) | {str(f.engine)} | {str(e) for e in f.corroborated_by}
            merged_engines[f.fingerprint] = sorted(seen)
    approved = sorted(approved_canon, key=_sort_key)
    duplicates_merged = len(approved_all) - len(approved)
    unverified = sorted((f for f in findings if f.status == FindingStatus.UNVERIFIED), key=_sort_key)
    rejected_all = sorted((f for f in findings if f.status == FindingStatus.REJECTED), key=_sort_key)
    hidden = [f for f in rejected_all if f.extra.get("kb", {}).get("state") == "hidden"]
    rejected = [f for f in rejected_all if f.extra.get("kb", {}).get("state") != "hidden"]
    items = {item.fingerprint: item for item in report.items}

    parts: list[str] = [_header(run, len(findings))]
    parts.append("## Executive summary")
    parts.append("")
    parts.append((report.executive_summary or "").strip() or "(none provided)")
    parts.append("")

    parts.append("## Findings")
    parts.append("")
    if duplicates_merged:
        parts.append(
            f"_{len(approved)} distinct issues. {duplicates_merged} further finding(s) reported the same "
            f"root cause from another engine and were merged — the engines that agreed are listed per row._"
        )
        parts.append("")
    parts.append(_summary_table(approved, items, merged_engines) if approved else "_No findings were approved this run._")
    parts.append("")

    parts.append("## Details")
    parts.append("")
    if approved:
        for i, f in enumerate(approved, start=1):
            parts.append(_detail_section(i, f, items.get(f.fingerprint), merged_engines))
    else:
        parts.append("_None._")
        parts.append("")

    parts.append(_not_verified_section(unverified))
    parts.append(_rejected_section(rejected))
    parts.append(_hidden_section(hidden, run.manifest.target_name))

    text = "\n".join(parts).rstrip() + "\n"
    run.run_dir.mkdir(parents=True, exist_ok=True)
    (run.run_dir / "FINDINGS-INVENTORY.md").write_text(text, encoding="utf-8")
    return text
