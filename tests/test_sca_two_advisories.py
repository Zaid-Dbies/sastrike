"""Two OSV advisories for the same package in one lockfile must be two findings.

The bug: `parse_sarif` hashed the
SARIF category/CWE, then `_augment_findings_with_package_info` overwrote them with 'dependency'/None —
and every osv result sits on line 1 with the advisory id never hashed, so every advisory in a lockfile
got the same fingerprint and `canonical_by_fingerprint` (the Auditor/approval key) kept only one.

No network, no real osv-scanner: a tiny fake `osv-scanner` executable writes a canned SARIF.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from sastrike.contracts.index import AnalysisSet
from sastrike.engine.base import EngineContext
from sastrike.engine.sca import osv as osv_mod
from sastrike.engine.sca.osv import OsvAdapter
from sastrike.orchestrator.approvals import canonical_by_fingerprint


def _result(rule_id: str, aka: str, cwe_tag: str) -> dict:
    return {
        "ruleId": rule_id,
        "level": "warning",
        "message": {"text": f"Package 'django@2.0.0' is vulnerable to '{rule_id}' (also known as '{aka}')."},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "requirements.txt"}}}],
        "properties": {"tags": [cwe_tag]},
    }


def _rule(rule_id: str, summary: str) -> dict:
    return {
        "id": rule_id,
        "shortDescription": {"text": f"{rule_id}: {summary}"},
        "properties": {"security-severity": "7.5", "tags": ["external/cwe/cwe-89"]},
    }


SARIF = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "osv-scanner", "rules": [
            _rule("GHSA-2m34-jcjv-45xf", "SQL injection in QuerySet.order_by"),
            _rule("GHSA-6r97-cj55-9hrq", "Denial of service in urlize"),
        ]}},
        "results": [
            _result("GHSA-2m34-jcjv-45xf", "CVE-2021-35042", "external/cwe/cwe-89"),
            _result("GHSA-6r97-cj55-9hrq", "CVE-2019-14235", "external/cwe/cwe-400"),
        ],
    }],
}


def _fake_osv(tmp_path: Path) -> Path:
    sarif_file = tmp_path / "canned.sarif"
    sarif_file.write_text(json.dumps(SARIF), encoding="utf-8")
    script = tmp_path / "fake-osv-scanner"
    script.write_text(
        "#!/bin/sh\n"
        'while [ $# -gt 0 ]; do\n'
        '  if [ "$1" = "--output-file" ]; then shift; cp "' + str(sarif_file) + '" "$1"; fi\n'
        "  shift\n"
        "done\n"
        "exit 1\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


def _ctx(tmp_path: Path, target: Path) -> EngineContext:
    aset = AnalysisSet(
        target_root=str(target), stacks=[], entries=[], included_files=0, included_bytes=0,
        included_tokens=0, excluded_files=0, excluded_by_reason={}, rules_source="test",
    )
    return EngineContext(
        run_id="test-run", target_root=target, run_dir=tmp_path / "run",
        out_dir=tmp_path / "run" / "engines" / "sca", cache_dir=tmp_path / "cache", aset=aset,
        files=[], stacks=[], config={"timeout_s": 30, "osv": {"enabled": True, "offline": True}}, docker={},
    )


@pytest.mark.asyncio
async def test_two_advisories_on_one_lockfile_are_two_findings(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    (target / "requirements.txt").write_text("django==2.0.0\n", encoding="utf-8")
    fake = _fake_osv(tmp_path)
    monkeypatch.setattr(osv_mod.shutil, "which", lambda name: str(fake))

    result = await OsvAdapter().run(_ctx(tmp_path, target))

    assert result.run.error is None, result.run.error
    assert len(result.findings) == 2
    assert {f.extra["advisory_ids"][0] for f in result.findings} == {
        "GHSA-2m34-jcjv-45xf", "GHSA-6r97-cj55-9hrq",
    }
    assert all(f.category == "dependency" and f.location.start_line == 1 for f in result.findings)

    fps = {f.fingerprint for f in result.findings}
    assert len(fps) == 2, "each advisory is its own finding identity"
    assert len({f.fingerprint_loc for f in result.findings}) == 2

    canonical = canonical_by_fingerprint(result.findings)
    assert len(canonical) == 2
    assert {f.extra["advisory_ids"][0] for f in canonical.values()} == {
        "GHSA-2m34-jcjv-45xf", "GHSA-6r97-cj55-9hrq",
    }


@pytest.mark.asyncio
async def test_sca_fingerprint_is_computed_from_final_fields(tmp_path, monkeypatch):
    """'Applied last': the stored fingerprint equals a recomputation from the finding's final
    category/CWE/advisory/package — not from the pre-augmentation SARIF category/CWE."""
    from sastrike.index.fingerprint import fingerprint_is_final

    target = tmp_path / "target"
    target.mkdir()
    (target / "requirements.txt").write_text("django==2.0.0\n", encoding="utf-8")
    fake = _fake_osv(tmp_path)
    monkeypatch.setattr(osv_mod.shutil, "which", lambda name: str(fake))

    result = await OsvAdapter().run(_ctx(tmp_path, target))

    assert result.findings
    for f in result.findings:
        assert fingerprint_is_final(f), f.extra
