"""Tests for CVE branch in verify_finding (Nuclei path)."""
from unittest.mock import AsyncMock

import pytest

from sastrike.config import RedactionConfig
from sastrike.contracts.finding import Confidence, Engine, Finding, Location, Severity
from sastrike.live.audit import LiveAudit
from sastrike.live.nuclei import NucleiError, NucleiResult
from sastrike.redaction import Redactor


def _cve_finding() -> Finding:
    return Finding(
        id="01HQ0000000000000000000001",
        fingerprint="a" * 64,
        fingerprint_loc="b" * 64,
        engine=Engine.OPENGREP,
        rule_id="CVE-2021-44228",
        category="rce",
        title="Log4Shell",
        description="log4j RCE via JNDI lookup",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        location=Location(path="pom.xml", start_line=1),
        snippet="log4j-core",
        run_id="test-run",
    )


@pytest.mark.asyncio
async def test_verify_finding_cve_uses_nuclei(tmp_path, monkeypatch):
    """When the finding is a CVE, verify_finding must use Nuclei not the AI agent."""
    from sastrike.live.targets import LiveTarget
    from sastrike.live.verify import verify_finding

    target = LiveTarget(name="lab", url="http://127.0.0.1:8080", kind="local")
    # LiveAudit(run_dir, redactor) stores verdicts at run_dir/live/*.json
    audit = LiveAudit(tmp_path, Redactor(RedactionConfig()))

    matched_result = NucleiResult(template_id="CVE-2021-44228", matched=True)
    monkeypatch.setattr("sastrike.live.verify.run_nuclei", AsyncMock(return_value=matched_result))

    finding = _cve_finding()
    verdict = await verify_finding(
        agent=None,  # must not be called for CVE findings
        finding=finding,
        target=target,
        client=None,  # must not be called for CVE findings
        audit=audit,
        pause=lambda msg: True,
    )
    assert verdict.verdict == "real"
    # Verdict file must be written at audit._dir / fingerprint.json = tmp_path/live/fingerprint.json
    assert (tmp_path / "live" / f"{finding.fingerprint}.json").exists()


@pytest.mark.asyncio
async def test_verify_finding_cve_nuclei_error(tmp_path, monkeypatch):
    """NucleiError → verdict is unsure, not a crash."""
    from sastrike.live.targets import LiveTarget
    from sastrike.live.verify import verify_finding

    target = LiveTarget(name="lab", url="http://127.0.0.1:8080", kind="local")
    audit = LiveAudit(tmp_path, Redactor(RedactionConfig()))
    monkeypatch.setattr(
        "sastrike.live.verify.run_nuclei",
        AsyncMock(side_effect=NucleiError("docker not found")),
    )
    finding = _cve_finding()
    verdict = await verify_finding(
        agent=None, finding=finding, target=target, client=None, audit=audit,
        pause=lambda msg: True,
    )
    assert verdict.verdict == "unsure"
