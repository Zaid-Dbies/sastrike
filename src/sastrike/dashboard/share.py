"""Summaries of a scan for the scan list, and a report page you can send to someone.

The shareable report is one self-contained HTML file: inline styles, no scripts, nothing loaded from
anywhere, and no paths from the machine that produced it. Everything that came from scanned code or from
the model is escaped, so it can be opened safely by whoever receives it.
"""

from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
_OPEN_STATUSES_EXCLUDED = ("rejected", "dropped", "false-positive-dynamic")
_SEV_COLOR = {"critical": "#ff4d8d", "high": "#ff8a3d", "medium": "#e3b341", "low": "#58a6ff", "info": "#9a9aa3"}


def latest_findings(run_dir: Path) -> list[dict]:
    """Current state of every finding record (last line per id)."""
    path = Path(run_dir) / "findings.jsonl"
    last: dict[str, dict] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict) and rec.get("id"):
                last[rec["id"]] = rec
    return list(last.values())


def distinct_findings(findings: list[dict]) -> list[dict]:
    """One entry per bug: duplicates and rejected findings are left out, and records that share a
    fingerprint (two engines, one bug) are merged, with every engine that reported it listed."""
    by_fp: dict[str, dict] = {}
    for f in findings:
        if f.get("duplicate_of") or str(f.get("status")) in _OPEN_STATUSES_EXCLUDED:
            continue
        fp = str(f.get("fingerprint") or f.get("id"))
        engines = {str(f.get("engine"))} | {str(e) for e in (f.get("corroborated_by") or [])}
        current = by_fp.get(fp)
        if current is None:
            by_fp[fp] = {**f, "engines": engines}
            continue
        current["engines"] |= engines
        if str(f.get("status")) == "approved" and str(current.get("status")) != "approved":
            by_fp[fp] = {**f, "engines": current["engines"]}
    out = []
    for f in by_fp.values():
        sev = str(f.get("severity", "")).lower()
        out.append({**f, "severity": sev if sev in SEVERITIES else "info", "engines": sorted(e for e in f["engines"] if e and e != "None")})

    def order(f: dict) -> tuple:
        loc = f.get("location") or {}
        return (SEVERITIES.index(f["severity"]), str(loc.get("path", "")), int(loc.get("start_line") or 0))

    return sorted(out, key=order)


def spent_usd(run_dir: Path) -> float:
    path = Path(run_dir) / "spend.jsonl"
    total = 0.0
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    total += float(json.loads(line).get("usd", 0) or 0)
                except (json.JSONDecodeError, TypeError, ValueError):
                    continue
    return round(total, 6)


def run_summary(run_dir: Path) -> dict:
    """What the scan list shows for one scan: open findings by severity, their total, and the spend."""
    findings = distinct_findings(latest_findings(run_dir))
    counts = dict.fromkeys(SEVERITIES, 0)
    for f in findings:
        counts[f["severity"]] += 1
    return {"counts": counts, "findings_total": len(findings), "spent_usd": spent_usd(run_dir)}


# ---------------------------------------------------------------------------------- shareable report

_LOGO = (
    '<svg viewBox="0 0 120 120" width="44" height="44" aria-hidden="true"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
    '<stop offset="0" stop-color="#ff2a1f"/><stop offset="0.55" stop-color="#e10600"/><stop offset="1" stop-color="#7a0000"/>'
    '</linearGradient></defs><polygon points="60,4 108.5,32 108.5,88 60,116 11.5,88 11.5,32" fill="url(#g)"/>'
    '<polygon points="60,15 99,37.5 99,82.5 60,105 21,82.5 21,37.5" fill="#0a0a0b"/>'
    '<polygon points="77,27 39,63 57,63 43,93 81,57 63,57" fill="url(#g)"/></svg>'
)

_CSS = """
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0a0a0b;color:#f2f2f3;font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:980px;margin:0 auto;padding:36px 22px 60px}
header{display:flex;gap:14px;align-items:center;border-bottom:1px solid #26262b;padding-bottom:18px;margin-bottom:22px}
h1{font-size:24px;margin:0;letter-spacing:-.4px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:#9a9aa3;margin:30px 0 10px}
.muted{color:#9a9aa3}
.meta{color:#9a9aa3;font-size:13px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px}
.stat{background:#131316;border:1px solid #26262b;border-radius:8px;padding:12px 14px}
.stat b{display:block;font-size:26px}
.stat span{color:#9a9aa3;font-size:12px}
.bar{display:flex;height:10px;border-radius:999px;overflow:hidden;background:#1a1a1f;margin:14px 0 4px}
.card{background:#131316;border:1px solid #26262b;border-radius:8px;padding:14px 16px;margin-bottom:10px;break-inside:avoid}
.head{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.sev{display:inline-block;min-width:70px;text-align:center;padding:1px 8px;border-radius:4px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;border:1px solid currentColor}
.title{font-weight:600}
.loc,code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.loc{color:#9a9aa3}
pre{background:#0a0a0b;border:1px solid #26262b;border-radius:8px;padding:10px 12px;overflow:auto;white-space:pre-wrap;margin:10px 0}
p{margin:8px 0}
table{width:100%;border-collapse:collapse;font-size:13.5px}
td,th{text-align:left;padding:7px 9px;border-bottom:1px solid #26262b;vertical-align:top}
th{color:#9a9aa3;font-weight:500;font-size:11px;text-transform:uppercase;letter-spacing:.06em}
footer{margin-top:34px;border-top:1px solid #26262b;padding-top:16px;color:#9a9aa3;font-size:13px}
@media print{body{background:#fff;color:#111}.card,.stat{background:#fff;border-color:#ccc}pre{background:#f6f6f6;border-color:#ddd}.muted,.meta,.loc,.stat span,footer,h2,th{color:#555}}
"""


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _sev_badge(sev: str) -> str:
    return f'<span class="sev" style="color:{_SEV_COLOR[sev]}">{_e(sev)}</span>'


def _location(f: dict) -> str:
    loc = f.get("location") or {}
    return f"{loc.get('path', '?')}:{loc.get('start_line', '?')}"


def _finding_card(f: dict) -> str:
    extras = " · ".join(str(x) for x in (f.get("category"), f.get("cwe"), f"confidence {f['confidence']}" if f.get("confidence") else "") if x)
    engines = ", ".join(f.get("engines") or [])
    snippet = f"<pre>{_e(f.get('snippet'))}</pre>" if f.get("snippet") else ""
    description = f"<p>{_e(f.get('description'))}</p>" if f.get("description") else ""
    return (
        '<div class="card"><div class="head">'
        f'{_sev_badge(f["severity"])}<span class="title">{_e(f.get("title") or f.get("rule_id") or "(untitled)")}</span>'
        f'<span class="loc">{_e(_location(f))}</span></div>'
        f"{snippet}{description}"
        f'<p class="muted">{_e(extras)}{" · " if extras and engines else ""}Found by: {_e(engines)} · Status: {_e(f.get("status"))}</p></div>'
    )


def render_share_html(run_dir: Path, manifest: dict) -> str:
    """The report page. Uses the project's name only: never the folder it was scanned from."""
    findings = distinct_findings(latest_findings(run_dir))
    code = [f for f in findings if "sca" not in f["engines"] and "secrets" not in f["engines"]]
    deps = [f for f in findings if "sca" in f["engines"]]
    secrets = [f for f in findings if "secrets" in f["engines"] and "sca" not in f["engines"]]
    counts = dict.fromkeys(SEVERITIES, 0)
    for f in findings:
        counts[f["severity"]] += 1
    total = len(findings)

    created = str(manifest.get("created_at") or "")
    try:
        created = datetime.fromisoformat(created).strftime("%d %B %Y")
    except ValueError:
        created = created[:10]
    stacks = ", ".join(str(s.get("stack")) for s in (manifest.get("stacks") or []) if isinstance(s, dict)) or "not detected"
    name = str(manifest.get("target_name") or "project")
    reviewed = sum(1 for f in findings if str(f.get("status")) == "approved")

    bar = "".join(
        f'<span style="width:{counts[s] / total * 100:.2f}%;background:{_SEV_COLOR[s]}"></span>' for s in SEVERITIES if total and counts[s]
    )
    stats = "".join(f'<div class="stat"><b style="color:{_SEV_COLOR[s]}">{counts[s]}</b><span>{s}</span></div>' for s in SEVERITIES)

    def section(title: str, items: list[dict], empty: str) -> str:
        body = "".join(_finding_card(f) for f in items) if items else f'<p class="muted">{_e(empty)}</p>'
        return f"<h2>{_e(title)} ({len(items)})</h2>{body}"

    dep_rows = "".join(
        f"<tr><td>{_sev_badge(f['severity'])}</td><td>{_e(f.get('title'))}</td><td class=\"loc\">{_e(_location(f))}</td></tr>" for f in deps
    )
    dep_table = (
        f"<h2>Vulnerable dependencies ({len(deps)})</h2>"
        + (f"<table><thead><tr><th>Severity</th><th>Advisory</th><th>Declared in</th></tr></thead><tbody>{dep_rows}</tbody></table>" if deps else '<p class="muted">None reported.</p>')
    )

    return (
        "<!doctype html>\n"
        f'<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Security scan report: {_e(name)}</title><style>{_CSS}</style></head><body><div class=\"wrap\">"
        f"<header>{_LOGO}<div><h1>Security scan report: {_e(name)}</h1>"
        f'<div class="meta">Scanned {_e(created)} with Sastrike · Languages: {_e(stacks)} · Scan mode: {_e(manifest.get("mode") or "full")}</div></div></header>'
        f'<div class="stats">{stats}<div class="stat"><b>{total}</b><span>findings in total</span></div></div>'
        f'<div class="bar">{bar}</div>'
        f'<p class="muted">{reviewed} of {total} findings were reviewed and approved by a person. The rest are waiting for review.</p>'
        + section("Code findings", code, "No code findings were reported.")
        + section("Secrets found in the code", secrets, "None reported.")
        + dep_table
        + "<footer><p>These findings are candidates for review. A scan does not prove that a project is free of "
        "vulnerabilities, and an automated finding can be wrong.</p>"
        "<p>Produced with Sastrike, a local source-code security scanner.</p></footer>"
        "</div></body></html>\n"
    )
