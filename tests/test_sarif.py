from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from sastrike.contracts import (
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.engine.base import started_run
from sastrike.engine.sarif import export_sarif, parse_sarif

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "src" / "sastrike" / "engine" / "schemas" / "sarif-schema-2.1.0.json"


@pytest.fixture(scope="module")
def sarif_schema():
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _opengrep_style_sarif(target_root: Path) -> dict:
    """Mirrors the exact shape emitted by a real `opengrep scan --sarif --dataflow-traces` run
    (verified manually against opengrep 1.30.0), including a taint codeFlow."""
    php_path = target_root / "app.php"
    php_path.write_text("<?php\n$x = $_GET['id'];\n$y = $x;\necho $y;\n", encoding="utf-8")
    uri = str(php_path)
    return {
        "version": "2.1.0",
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Opengrep OSS",
                        "semanticVersion": "1.30.0",
                        "rules": [
                            {
                                "id": "sastrike.laravel.xss.tainted-echo",
                                "name": "sastrike.laravel.xss.tainted-echo",
                                "shortDescription": {"text": "Opengrep Finding: tainted echo"},
                                "fullDescription": {"text": "tainted echo of GET param"},
                                "help": {"text": "tainted echo of GET param", "markdown": "tainted echo"},
                                "defaultConfiguration": {"level": "error"},
                                "properties": {
                                    "precision": "very-high",
                                    "tags": [
                                        "CWE-79: Cross-site Scripting",
                                        "HIGH CONFIDENCE",
                                        "OWASP-A03:2021",
                                        "security",
                                        "xss",
                                    ],
                                },
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "sastrike.laravel.xss.tainted-echo",
                        "message": {"text": "tainted echo of GET param"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                                    "region": {
                                        "startLine": 4,
                                        "endLine": 4,
                                        "startColumn": 1,
                                        "endColumn": 9,
                                        "snippet": {"text": "echo $y;"},
                                    },
                                }
                            }
                        ],
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": uri},
                                                        "region": {
                                                            "startLine": 2,
                                                            "endLine": 2,
                                                            "startColumn": 6,
                                                            "endColumn": 17,
                                                            "snippet": {"text": "$_GET['id']"},
                                                        },
                                                    },
                                                    "message": {"text": "Source: '$_GET['id']'"},
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": uri},
                                                        "region": {
                                                            "startLine": 3,
                                                            "endLine": 3,
                                                            "startColumn": 1,
                                                            "endColumn": 3,
                                                            "snippet": {"text": "$y"},
                                                        },
                                                    },
                                                    "message": {"text": "Propagator: '$y'"},
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": uri},
                                                        "region": {
                                                            "startLine": 4,
                                                            "endLine": 4,
                                                            "startColumn": 1,
                                                            "endColumn": 9,
                                                            "snippet": {"text": "echo $y;"},
                                                        },
                                                    },
                                                    "message": {"text": "Sink: 'echo $y;'"},
                                                }
                                            },
                                        ]
                                    }
                                ]
                            }
                        ],
                        "properties": {},
                    }
                ],
            }
        ],
    }


def test_parse_sarif_opengrep_dialect(tmp_path: Path):
    target_root = tmp_path / "target"
    target_root.mkdir()
    doc = _opengrep_style_sarif(target_root)
    sarif_path = tmp_path / "opengrep.sarif"
    sarif_path.write_text(json.dumps(doc), encoding="utf-8")

    findings, flows, taint_nodes, edges = parse_sarif(
        sarif_path, engine=Engine.OPENGREP, target_root=target_root, run_id="run-1"
    )

    assert len(findings) == 1
    f = findings[0]
    assert f.engine == Engine.OPENGREP
    assert f.rule_id == "sastrike.laravel.xss.tainted-echo"
    assert f.cwe == "CWE-79"
    assert f.owasp_2021 == "A03:2021"
    assert f.category == "xss"
    assert f.confidence == Confidence.HIGH
    assert f.severity == Severity.HIGH
    assert f.location.path == "app.php"
    assert f.location.start_line == 4
    # snippet is re-read from the physical file, not trusted from SARIF
    assert f.snippet == "echo $y;"
    assert f.extra["view"] == "original"
    assert f.status == FindingStatus.CANDIDATE

    assert len(taint_nodes) == 2
    roles = {n.role for n in taint_nodes}
    assert roles == {"source", "sink"}
    assert len(edges) == 2  # source->propagator, propagator->sink
    assert len(flows) == 1
    assert flows[0].complete is True
    assert flows[0].engine == Engine.OPENGREP
    assert len(flows[0].edge_ids) == 2


def test_parse_sarif_relativizes_docker_and_srcroot_uris(tmp_path: Path):
    target_root = tmp_path / "target"
    target_root.mkdir()
    (target_root / "sub").mkdir()
    (target_root / "sub" / "f.py").write_text("import os\nos.system(x)\n", encoding="utf-8")

    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "opengrep", "rules": []}},
                "results": [
                    {
                        "ruleId": "python.lang.security.command-injection",
                        "message": {"text": "cmd injection"},
                        "level": "warning",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "/target/sub/f.py"},
                                    "region": {"startLine": 2},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    sarif_path = tmp_path / "x.sarif"
    sarif_path.write_text(json.dumps(doc), encoding="utf-8")

    findings, *_ = parse_sarif(sarif_path, engine=Engine.OPENGREP, target_root=target_root, run_id="run-1")
    assert len(findings) == 1
    assert findings[0].location.path == "sub/f.py"
    assert findings[0].category == "command-injection"
    assert findings[0].severity == Severity.MEDIUM  # 'warning' level


def test_parse_sarif_missing_file_never_raises(tmp_path: Path):
    findings, flows, nodes, edges = parse_sarif(
        tmp_path / "does-not-exist.sarif", engine=Engine.OPENGREP, target_root=tmp_path, run_id="run-1"
    )
    assert findings == flows == nodes == edges == []


def _make_finding(rule_id: str, category: str, cwe: str | None, engine: Engine) -> Finding:
    snippet = "echo $x;"
    fp, fp_loc = compute_fingerprints(category=category, cwe=cwe, path="a.php", symbol=None, snippet=snippet, start_line=3)
    return Finding(
        id="f1",
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=engine,
        rule_id=rule_id,
        category=category,
        title="Tainted echo",
        description="A tainted variable reached an echo sink.",
        cwe=cwe,
        owasp_2021="A03:2021" if cwe else None,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path="a.php", start_line=3, end_line=3),
        snippet=snippet,
        status=FindingStatus.VALIDATED,
        run_id="run-1",
    )


def test_export_sarif_validates_against_schema(sarif_schema, tmp_path: Path):
    findings = [
        _make_finding("sastrike.laravel.xss.tainted-echo", "xss", "CWE-79", Engine.OPENGREP),
        _make_finding("php.security.audit.hardcoded-secret", "secret", "CWE-798", Engine.SECRETS),
    ]
    engine_runs = [
        started_run("opengrep", None, files=3, version="1.30.0"),
        started_run("sca", None, files=0, version="1.9.2"),
    ]
    doc = export_sarif(findings, run_id="run-1", target_root=tmp_path, engine_runs=engine_runs)

    jsonschema.validate(doc, sarif_schema)

    engines_present = {run["tool"]["driver"]["name"] for run in doc["runs"]}
    assert "opengrep" in engines_present
    assert "sca" in engines_present  # ran, found nothing -> still an (empty) run
    assert "secrets" in engines_present  # findings present even though no matching EngineRun


def test_export_sarif_partial_fingerprints_carry_the_recipe_version(tmp_path: Path):
    """The fingerprint recipe changed (v1 -> v2); the SARIF keys say so (v1 values are not comparable)."""
    f = _make_finding("sastrike.laravel.xss.tainted-echo", "xss", "CWE-79", Engine.OPENGREP)
    doc = export_sarif([f], run_id="run-1", target_root=tmp_path, engine_runs=[])
    pf = doc["runs"][0]["results"][0]["partialFingerprints"]
    assert pf == {"sastrike/v2": f.fingerprint, "sastrike/loc/v2": f.fingerprint_loc}


def test_export_sarif_empty_findings_still_valid(sarif_schema, tmp_path: Path):
    doc = export_sarif([], run_id="run-1", target_root=tmp_path, engine_runs=[started_run("opengrep", None, files=0)])
    jsonschema.validate(doc, sarif_schema)
    assert doc["runs"][0]["results"] == []


def test_export_sarif_marks_memory_state(sarif_schema, tmp_path: Path):
    hidden = _make_finding("sastrike.laravel.xss.tainted-echo", "xss", "CWE-79", Engine.OPENGREP).model_copy(
        update={
            "status": FindingStatus.REJECTED,
            "extra": {"kb": {"state": "hidden", "decided_at": "2026-09-01T10:00:00+00:00", "note": "private note"}},
        }
    )
    plain = _make_finding("php.security.audit.hardcoded-secret", "secret", "CWE-798", Engine.SECRETS)
    doc = export_sarif([hidden, plain], run_id="run-1", target_root=tmp_path, engine_runs=[])
    jsonschema.validate(doc, sarif_schema)

    results = {r["ruleId"]: r for run in doc["runs"] for r in run["results"]}
    memory = results["sastrike.laravel.xss.tainted-echo"]["properties"]["memory"]
    assert memory == {"state": "hidden", "decided_at": "2026-09-01T10:00:00+00:00"}
    assert "private note" not in json.dumps(doc)
    assert "memory" not in results["php.security.audit.hardcoded-secret"]["properties"]
