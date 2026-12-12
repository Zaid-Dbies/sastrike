"""Minimal local SARIF 2.1.0 reader, used ONLY if `sastrike.engine.sarif` is not
importable at runtime. The full reader is preferred whenever it's available — see the
try/except import in psalm.py. Not a full SARIF implementation: no schema validation, best-effort
CWE/severity mapping. Matches the shape of `sastrike.engine.sarif.parse_sarif`.
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any

from sastrike.contracts.codeindex import Flow, FlowEdge, TaintNode
from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.logging import get_logger

log = get_logger(__name__)

_CWE_TAG_RE = re.compile(r"cwe-(\d+)", re.IGNORECASE)
_LEVEL_TO_SEVERITY = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW, "none": Severity.INFO}


def parse_sarif(
    path: Path,
    *,
    engine: Engine | str,
    target_root: Path,
    run_id: str,
    stack: Any | None = None,
) -> tuple[list[Finding], list[Flow], list[TaintNode], list[FlowEdge]]:
    findings: list[Finding] = []
    flows: list[Flow] = []
    taint_nodes: list[TaintNode] = []
    edges: list[FlowEdge] = []

    target_root = Path(target_root)
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("php._sarif_min.parse_failed", path=str(path), error=str(exc))
        return findings, flows, taint_nodes, edges

    stack_val = getattr(stack, "value", stack)
    engine_val = getattr(engine, "value", engine)

    for run_obj in doc.get("runs") or []:
        rules = {r.get("id"): r for r in (run_obj.get("tool", {}).get("driver", {}).get("rules") or [])}
        for result in run_obj.get("results") or []:
            rule_id = result.get("ruleId") or "unknown"
            rule = rules.get(rule_id, {})
            level = result.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning"
            severity = _LEVEL_TO_SEVERITY.get(level, Severity.MEDIUM)

            loc = (result.get("locations") or [{}])[0].get("physicalLocation", {})
            uri = (loc.get("artifactLocation") or {}).get("uri", "")
            rel = uri.removeprefix("file://")
            rel = rel.lstrip("/")
            try:
                rel = str(Path(rel).relative_to(target_root)) if Path(rel).is_absolute() else rel
            except ValueError:
                pass
            start_line = (loc.get("region") or {}).get("startLine", 1)
            end_line = (loc.get("region") or {}).get("endLine")
            snippet = (loc.get("region") or {}).get("snippet", {}).get("text", "") or _read_line(
                target_root, rel, start_line
            )

            cwe = None
            tags = (rule.get("properties") or {}).get("tags") or []
            for tag in tags:
                m = _CWE_TAG_RE.search(str(tag))
                if m:
                    cwe = f"CWE-{m.group(1)}"
                    break

            message = (result.get("message") or {}).get("text", rule_id)
            category = rule_id.split(".")[-1].split("-")[0] if rule_id else "other"

            location = Location(path=rel or "?", start_line=max(1, start_line), end_line=end_line)
            fp, fp_loc = compute_fingerprints(  # provisional: index/builder.py applies the recipe last
                category=category, cwe=cwe, path=location.path, start_line=location.start_line, rule_id=rule_id,
                snippet=snippet,
            )
            findings.append(
                Finding(
                    id=str(uuid.uuid4()),
                    fingerprint=fp,
                    fingerprint_loc=fp_loc,
                    engine=engine if isinstance(engine, Engine) else Engine(engine_val) if engine_val in Engine._value2member_map_ else Engine.OPENGREP,
                    rule_id=rule_id,
                    category=category,
                    title=message[:200],
                    description=message,
                    cwe=cwe,
                    severity=severity,
                    confidence=Confidence.MEDIUM,
                    location=location,
                    snippet=snippet[:4000],
                    run_id=run_id,
                    stack=stack_val,
                )
            )
    return findings, flows, taint_nodes, edges


def _read_line(target_root: Path, rel: str, line: int) -> str:
    try:
        text = (target_root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        if 1 <= line <= len(text):
            return text[line - 1].strip()
    except OSError:
        pass
    return ""
