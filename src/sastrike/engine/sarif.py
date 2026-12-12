"""SARIF 2.1.0 import/export.

`parse_sarif` turns a SARIF file produced by any of our scanners (Opengrep, Psalm, osv-scanner — all
semgrep/SARIF-2.1.0-ish dialects, with different conventions for where CWE/confidence/security-severity
live) into Sastrike's own `Finding`/`Flow`/`TaintNode`/`FlowEdge` contracts. `export_sarif` does the
reverse for the combined `findings.sarif` Sastrike writes at the end of the engine step, one SARIF `run`
per engine — this is what a human would load into a SARIF viewer (e.g. VS Code's SARIF viewer or GitHub
code scanning) to browse everything Sastrike found, engine-tagged.

Snippets: SARIF's own `region.snippet.text` is not trusted for `Finding.snippet` because some producers
truncate or normalize it. Instead we re-read the physical line(s) at `region.startLine..endLine`. Given a
`snippet_source` (every engine adapter passes one) they come from the REDACTED view of the run — the
original line may hold a secret and snippets are sent to the model — with only the original's sha256 kept
in `extra["original_snippet_sha256"]`. Without one (standalone parsing) they come from `target_root`,
falling back to the SARIF-provided snippet text, then to "".
"""

from __future__ import annotations

import itertools
import re
import uuid
from pathlib import Path
from typing import Any

from sastrike.contracts.codeindex import EdgeKind, Flow, FlowEdge, TaintNode
from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    Location,
    Severity,
)
from sastrike.engine.categories import category_for, normalize_cwe, owasp_for
from sastrike.index.fingerprint import finalize_fingerprint
from sastrike.index.ids import edge_id, flow_id, node_id
from sastrike.logging import get_logger
from sastrike.redaction.snippets import SnippetSource, sha256_text

log = get_logger(__name__)

SARIF_SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"

_LEVEL_TO_SEVERITY = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}
_SEVERITY_TO_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_CWE_TAG_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_OWASP_TAG_RE = re.compile(r"A(0[1-9]|10):2021", re.IGNORECASE)
_CONFIDENCE_TAG_RE = re.compile(r"^(HIGH|MEDIUM|LOW)\s*CONFIDENCE$", re.IGNORECASE)


# --------------------------------------------------------------------------------------------- import


def _clean_uri(uri: str, target_root: Path) -> str:
    """Relative-POSIX-ize a SARIF artifactLocation.uri: strips file://, %SRCROOT%/, /target/ (docker
    mount) prefixes, then relativizes anything still absolute against target_root."""
    if not uri:
        return ""
    u = uri
    u = u.removeprefix("file://")
    if u.startswith("%SRCROOT%/"):
        u = u[len("%SRCROOT%/") :]
    elif u == "%SRCROOT%":
        u = ""
    if u.startswith("/target/"):
        u = u[len("/target/") :]
    elif u == "/target":
        u = ""
    u = u.replace("\\", "/")
    if u.startswith("/"):
        try:
            resolved_root = target_root.resolve()
            rel = Path(u).resolve().relative_to(resolved_root)
            u = rel.as_posix()
        except (OSError, ValueError):
            root_str = str(target_root.resolve())
            if u.startswith(root_str):
                u = u[len(root_str) :].lstrip("/")
            else:
                u = u.lstrip("/")
    while u.startswith("./"):
        u = u[2:]
    return u


def _read_snippet(target_root: Path, rel_path: str, start_line: int, end_line: int | None, fallback: str) -> str:
    end_line = end_line or start_line
    try:
        full = (target_root / rel_path).resolve()
        full.relative_to(target_root.resolve())  # path-safety: never read outside target_root
        text = full.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        if 1 <= start_line <= len(lines):
            chunk = lines[start_line - 1 : min(end_line, len(lines))]
            snippet = "\n".join(chunk)
            if snippet:
                return snippet[:4000]
    except (OSError, ValueError):
        pass
    return (fallback or "")[:4000]


def _rule_by_id(run_obj: dict) -> dict[str, dict]:
    rules = run_obj.get("tool", {}).get("driver", {}).get("rules", []) or []
    by_id = {r.get("id"): r for r in rules if r.get("id")}
    return by_id, rules


def _collect_tags(rule: dict, result: dict) -> list[str]:
    tags = list((rule.get("properties") or {}).get("tags") or [])
    tags += list((result.get("properties") or {}).get("tags") or [])
    return tags


def _cwe_from(rule: dict, result: dict, tags: list[str]) -> str | None:
    for props in (result.get("properties") or {}, rule.get("properties") or {}):
        raw = props.get("cwe")
        if raw:
            candidates = raw if isinstance(raw, list) else [raw]
            for c in candidates:
                norm = normalize_cwe(c)
                if norm:
                    return norm
    for tag in tags:
        m = _CWE_TAG_RE.search(str(tag))
        if m:
            return f"CWE-{int(m.group(1))}"
    # Psalm-style: CWE mentioned in the rule's help/fullDescription prose.
    for text_holder in (rule.get("help") or {}, rule.get("fullDescription") or {}):
        text = text_holder.get("text") or text_holder.get("markdown") or ""
        m = _CWE_TAG_RE.search(text)
        if m:
            return f"CWE-{int(m.group(1))}"
    return None


def _owasp_from(rule: dict, result: dict, tags: list[str], cwe: str | None) -> str | None:
    for props in (result.get("properties") or {}, rule.get("properties") or {}):
        raw = props.get("owasp")
        if raw:
            candidates = raw if isinstance(raw, list) else [raw]
            for c in candidates:
                m = _OWASP_TAG_RE.search(str(c))
                if m:
                    return f"A{m.group(1)}:2021"
    for tag in tags:
        m = _OWASP_TAG_RE.search(str(tag))
        if m:
            return f"A{m.group(1)}:2021"
    return owasp_for(cwe)


def _confidence_from(rule: dict, result: dict, tags: list[str]) -> Confidence:
    for props in (result.get("properties") or {}, rule.get("properties") or {}):
        raw = props.get("confidence")
        if raw:
            raw_s = str(raw).strip().upper()
            if raw_s in ("HIGH", "MEDIUM", "LOW"):
                return Confidence(raw_s.lower())
    for tag in tags:
        m = _CONFIDENCE_TAG_RE.match(str(tag).strip())
        if m:
            return Confidence(m.group(1).lower())
    return Confidence.MEDIUM


def _security_severity_score(rule: dict, result: dict) -> float | None:
    for props in (result.get("properties") or {}, rule.get("properties") or {}):
        raw = props.get("security-severity")
        if raw is not None:
            try:
                return float(raw)
            except (TypeError, ValueError):
                continue
    return None


def _severity_from(level: str, rule: dict, result: dict, tags: list[str]) -> Severity:
    severity = _LEVEL_TO_SEVERITY.get((level or "warning").lower(), Severity.MEDIUM)
    score = _security_severity_score(rule, result)
    if score is not None:
        if score >= 9:
            severity = Severity.CRITICAL
        elif score >= 7:
            severity = Severity.HIGH
        elif score >= 4:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW
    impact = None
    for props in (result.get("properties") or {}, rule.get("properties") or {}):
        if props.get("impact"):
            impact = str(props["impact"]).upper()
            break
    if impact == "HIGH" or any("IMPACT" in str(t).upper() and "HIGH" in str(t).upper() for t in tags):
        severity = Severity.HIGH
    return severity


def _title_and_description(rule: dict, result: dict) -> tuple[str, str]:
    msg = ((result.get("message") or {}).get("text") or "").strip()
    short = ((rule.get("shortDescription") or {}).get("text") or "").strip()
    full = ((rule.get("fullDescription") or {}).get("text") or "").strip()
    help_text = ((rule.get("help") or {}).get("text") or "").strip()
    title = short or msg or rule.get("id", "finding")
    description = full or help_text or msg or title
    return title[:200], description


def _threadflow_locations(result: dict) -> list[dict]:
    locs: list[dict] = []
    for code_flow in result.get("codeFlows") or []:
        for thread_flow in code_flow.get("threadFlows") or []:
            for loc in thread_flow.get("locations") or []:
                locs.append(loc.get("location") or {})
    return locs


def parse_sarif(
    path: Path,
    *,
    engine: Engine | str,
    target_root: Path,
    run_id: str,
    stack: Any | None = None,
    snippet_source: SnippetSource | None = None,
) -> tuple[list[Finding], list[Flow], list[TaintNode], list[FlowEdge]]:
    """Parse one SARIF file into (findings, flows, taint_nodes, edges). Never raises on a malformed
    file — logs and returns empty lists, matching "an engine never kills the pipeline"."""
    findings: list[Finding] = []
    flows: list[Flow] = []
    taint_nodes: list[TaintNode] = []
    edges: list[FlowEdge] = []

    target_root = Path(target_root)
    try:
        import json

        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("sarif.parse_failed", path=str(path), error=str(exc))
        return findings, flows, taint_nodes, edges

    stack_val = getattr(stack, "value", stack)

    for run_obj in doc.get("runs") or []:
        rules_by_id, rules_list = _rule_by_id(run_obj)
        for result in run_obj.get("results") or []:
            rule_id = result.get("ruleId") or ""
            rule = rules_by_id.get(rule_id, {})
            if not rule and "ruleIndex" in result:
                idx = result["ruleIndex"]
                if isinstance(idx, int) and 0 <= idx < len(rules_list):
                    rule = rules_list[idx]
                    rule_id = rule.get("id", rule_id)

            locations = result.get("locations") or []
            if not locations:
                continue
            phys = (locations[0] or {}).get("physicalLocation") or {}
            artifact = phys.get("artifactLocation") or {}
            region = phys.get("region") or {}
            rel_path = _clean_uri(artifact.get("uri", ""), target_root)
            if not rel_path:
                continue
            start_line = max(1, int(region.get("startLine") or 1))
            end_line = region.get("endLine")
            end_line = int(end_line) if end_line else None
            start_col = region.get("startColumn")
            end_col = region.get("endColumn")
            start_col = int(start_col) if isinstance(start_col, int) and start_col >= 1 else None
            end_col = int(end_col) if isinstance(end_col, int) and end_col >= 1 else None

            tags = _collect_tags(rule, result)
            cwe = _cwe_from(rule, result, tags)
            owasp = _owasp_from(rule, result, tags, cwe)
            confidence = _confidence_from(rule, result, tags)
            level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            severity = _severity_from(level, rule, result, tags)
            category = category_for(rule_id, tags, cwe)
            title, description = _title_and_description(rule, result)

            fallback_snippet = ((region.get("snippet") or {}).get("text") or "")
            snippet = _read_snippet(target_root, rel_path, start_line, end_line, fallback_snippet)
            view_extra: dict[str, Any] = {"view": "original"}
            if snippet_source is not None:
                view_extra = {
                    "view": snippet_source.view(rel_path),
                    "original_snippet_sha256": sha256_text(snippet),
                }
                snippet = snippet_source.lines(rel_path, start_line, end_line)[:4000]

            symbol = None
            for loc in locations[:1]:
                logical = (loc.get("logicalLocations") or [{}])[0]
                symbol = logical.get("fullyQualifiedName") or logical.get("name")

            location = Location(
                path=rel_path,
                start_line=start_line,
                end_line=end_line,
                start_col=start_col,
                end_col=end_col,
                symbol=symbol,
            )
            finding = Finding(
                id=str(uuid.uuid4()),
                fingerprint="",  # set last, below
                fingerprint_loc="",
                engine=engine,
                rule_id=rule_id or "unknown",
                category=category,
                title=title,
                description=description,
                cwe=cwe,
                owasp_2021=owasp,
                severity=severity,
                confidence=confidence,
                location=location,
                snippet=snippet,
                status=FindingStatus.CANDIDATE,
                run_id=run_id,
                stack=stack_val,
                extra={
                    "sarif_rule_id": rule_id,
                    "sarif_tags": tags,
                    "partial_fingerprints": result.get("partialFingerprints") or {},
                    **view_extra,
                },
            )
            # Applied last: the real line from the redacted view when there is one. The SARIF
            # logicalLocation symbol is display-only; index/builder.py adds the index's symbol.
            finding = finalize_fingerprint(finding, snippets=snippet_source)
            findings.append(finding)

            # ---- taint mode codeFlows -> TaintNode(source), TaintNode(sink), FlowEdges, Flow
            tf_locations = _threadflow_locations(result)
            if len(tf_locations) >= 2:
                hops: list[tuple[str, dict, dict]] = []  # (role_for_id, phys, region)
                for i, loc in enumerate(tf_locations):
                    lp = (loc.get("physicalLocation") or {})
                    lregion = lp.get("region") or {}
                    role = "source" if i == 0 else ("sink" if i == len(tf_locations) - 1 else "propagator")
                    hops.append((role, lp, lregion))

                node_ids: list[str] = []
                source_node: TaintNode | None = None
                sink_node: TaintNode | None = None
                for role, lp, lregion in hops:
                    lartifact = lp.get("artifactLocation") or {}
                    lrel = _clean_uri(lartifact.get("uri", ""), target_root) or rel_path
                    lline = max(1, int(lregion.get("startLine") or start_line))
                    lcol = lregion.get("startColumn")
                    lcol = int(lcol) if isinstance(lcol, int) and lcol >= 1 else None
                    nid = node_id(lrel, lline, lcol, role, category)
                    node_ids.append(nid)
                    if role in ("source", "sink"):
                        if snippet_source is not None:
                            lsnippet = snippet_source.line(lrel, lline)[:1000]
                        else:
                            lsnippet = _read_snippet(
                                target_root, lrel, lline, lline, (lregion.get("snippet") or {}).get("text", "")
                            )
                        tn = TaintNode(
                            id=nid,
                            role=role,
                            sub_kind=category,
                            location=Location(path=lrel, start_line=lline, start_col=lcol),
                            symbol_id=None,
                            snippet=lsnippet,
                            pattern_id=rule_id or "unknown",
                            engine=engine,
                            confidence=confidence,
                            attrs={},
                        )
                        taint_nodes.append(tn)
                        if role == "source":
                            source_node = tn
                        else:
                            sink_node = tn

                edge_ids: list[str] = []
                for a, b in itertools.pairwise(node_ids):
                    eid = edge_id(EdgeKind.ASSIGN, a, b, rel_path, start_line)
                    edges.append(
                        FlowEdge(
                            id=eid,
                            kind=EdgeKind.ASSIGN,
                            from_id=a,
                            to_id=b,
                            location=location,
                            engine=engine,
                            confidence=confidence,
                            attrs={},
                        )
                    )
                    edge_ids.append(eid)

                if source_node and sink_node:
                    flows.append(
                        Flow(
                            id=flow_id(source_node.id, sink_node.id, engine),
                            source_id=source_node.id,
                            sink_id=sink_node.id,
                            edge_ids=edge_ids,
                            engine=engine,
                            complete=True,
                            confidence=confidence,
                            notes=f"{engine} taint codeFlow ({rule_id})",
                        )
                    )

    return findings, flows, taint_nodes, edges


# --------------------------------------------------------------------------------------------- export


def _rule_entry(rule_id: str, findings_for_rule: list[Finding]) -> dict:
    f0 = findings_for_rule[0]
    tags = [t for t in {f0.category, *(f.category for f in findings_for_rule)} if t]
    if f0.cwe:
        tags.append(f0.cwe)
    if f0.owasp_2021:
        tags.append(f0.owasp_2021)
    return {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": f0.title},
        "fullDescription": {"text": f0.description or f0.title},
        "help": {"text": f0.description or f0.title},
        "defaultConfiguration": {"level": _SEVERITY_TO_LEVEL.get(f0.severity, "warning")},
        "properties": {
            "tags": sorted(set(tags)),
            "category": f0.category,
            "cwe": f0.cwe,
            "owasp": f0.owasp_2021,
        },
    }


def _result_entry(f: Finding) -> dict:
    region: dict[str, Any] = {"startLine": f.location.start_line}
    if f.location.end_line:
        region["endLine"] = f.location.end_line
    if f.location.start_col:
        region["startColumn"] = f.location.start_col
    if f.location.end_col:
        region["endColumn"] = f.location.end_col
    region["snippet"] = {"text": f.snippet[:2000]}

    result: dict[str, Any] = {
        "ruleId": f.rule_id,
        "level": _SEVERITY_TO_LEVEL.get(f.severity, "warning"),
        "message": {"text": f.description or f.title},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f.location.path, "uriBaseId": "%SRCROOT%"},
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {
            "sastrike/v2": f.fingerprint,  # v2 = current fingerprint recipe; v1 values are not comparable
            "sastrike/loc/v2": f.fingerprint_loc,
        },
        "properties": {
            "status": f.status.value,
            "confidence": f.confidence.value,
            "category": f.category,
            "severity": f.severity.value,
        },
    }
    kb = f.extra.get("kb")
    if isinstance(kb, dict) and kb.get("state"):
        # Memory: e.g. a REJECTED result with state "hidden" was hidden by your own earlier
        # decision, not rejected this run. The note stays out (private, free text).
        result["properties"]["memory"] = {"state": kb.get("state"), "decided_at": kb.get("decided_at")}
    if f.cwe:
        result["taxa"] = [{"toolComponent": {"name": "CWE"}, "id": f.cwe.split("-", 1)[1]}]
    return result


def export_sarif(findings: list[Finding], *, run_id: str, target_root: Path, engine_runs: list[Any]) -> dict:
    """Builds a SARIF 2.1.0 document with one `run` per engine (from `engine_runs`, so an engine that
    ran and found nothing still gets an empty run — it's evidence the engine executed)."""
    by_engine: dict[str, list[Finding]] = {}
    for f in findings:
        by_engine.setdefault(str(f.engine), []).append(f)

    engine_names = list(dict.fromkeys([str(getattr(r, "engine", r.get("engine") if isinstance(r, dict) else r)) for r in engine_runs]))
    for name in by_engine:
        if name not in engine_names:
            engine_names.append(name)

    all_cwes: set[str] = {f.cwe for f in findings if f.cwe}

    runs_out = []
    for engine_name in engine_names:
        engine_findings = by_engine.get(engine_name, [])
        version = None
        for r in engine_runs:
            r_engine = str(getattr(r, "engine", r.get("engine") if isinstance(r, dict) else r))
            if r_engine == engine_name:
                version = getattr(r, "version", r.get("version") if isinstance(r, dict) else None)
                break

        by_rule: dict[str, list[Finding]] = {}
        for f in engine_findings:
            by_rule.setdefault(f.rule_id, []).append(f)
        rules = [_rule_entry(rid, fs) for rid, fs in sorted(by_rule.items())]

        run_doc: dict[str, Any] = {
            "tool": {
                "driver": {
                    "name": engine_name,
                    "version": version or "unknown",
                    "rules": rules,
                }
            },
            "results": [_result_entry(f) for f in engine_findings],
            "properties": {"run_id": run_id, "target_root": str(target_root)},
        }
        if all_cwes:
            run_doc["taxonomies"] = [
                {
                    "name": "CWE",
                    "organization": "MITRE",
                    "shortDescription": {"text": "Common Weakness Enumeration"},
                    "taxa": sorted(
                        ({"id": c.split("-", 1)[1], "name": c} for c in all_cwes), key=lambda t: int(t["id"])
                    ),
                }
            ]
        runs_out.append(run_doc)

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": runs_out,
    }
