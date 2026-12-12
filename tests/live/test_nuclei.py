import json
from unittest.mock import AsyncMock

import pytest

from sastrike.config import LiveConfig, RedactionConfig
from sastrike.contracts.finding import Confidence, Engine, Finding, Location, Severity
from sastrike.live.audit import LiveAudit
from sastrike.live.nuclei import (
    NucleiError,
    NucleiResult,
    is_cve_finding,
    load_nuclei_settings,
    nuclei_verdict,
    run_nuclei,
)
from sastrike.live.targets import LiveTarget
from sastrike.redaction import Redactor


def _run(tmp_path, cve_id="CVE-2021-44228"):
    """run_nuclei against a registered local lab with the repo's pinned settings."""
    return run_nuclei(
        cve_id, LiveTarget(name="lab", url="http://127.0.0.1:8080", kind="local"),
        live_cfg=LiveConfig(), settings=load_nuclei_settings(),
        audit=LiveAudit(tmp_path, Redactor(RedactionConfig())), fingerprint="fp1",
        pause=lambda m: True,
    )


def _finding(rule_id: str = "CVE-2021-44228", engine: Engine = Engine.NUCLEI) -> Finding:
    return Finding(
        id="i1",
        fingerprint="fp1",
        fingerprint_loc="fp1l",
        engine=engine,
        rule_id=rule_id,
        category="cve",
        title="Test",
        description="Test finding description",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path="pom.xml", start_line=1),
        snippet="log4j",
        run_id="run1",
    )


def test_is_cve_finding_uppercase():
    assert is_cve_finding(_finding(rule_id="CVE-2021-44228", engine=Engine.BANDIT))


def test_is_cve_finding_lowercase():
    assert is_cve_finding(_finding(rule_id="cve-2021-44228", engine=Engine.BANDIT))


def test_is_cve_finding_nuclei_engine():
    assert is_cve_finding(_finding(rule_id="some-rule", engine=Engine.NUCLEI))


def test_is_cve_finding_false_for_regular():
    assert not is_cve_finding(_finding(rule_id="php.lang.sqli", engine=Engine.OPENGREP))


def test_is_cve_finding_does_not_match_cv_prefix():
    assert not is_cve_finding(_finding(rule_id="CVSS-note-123", engine=Engine.OPENGREP))


def test_nuclei_verdict_matched():
    result = NucleiResult(template_id="CVE-2021-44228", matched=True)
    v = nuclei_verdict(result, None)
    assert v.verdict == "real"
    assert v.confidence == Confidence.HIGH


def test_nuclei_verdict_not_matched_after_proven_run():
    result = NucleiResult(template_id="CVE-2021-44228", matched=False, executed=True)
    v = nuclei_verdict(result, None)
    assert v.verdict == "fake"
    assert v.confidence == Confidence.MEDIUM


def test_nuclei_verdict_not_matched_without_proof_is_unsure():
    result = NucleiResult(template_id="CVE-2021-44228", matched=False)
    v = nuclei_verdict(result, None)
    assert v.verdict == "unsure"
    assert v.confidence == Confidence.LOW


def test_nuclei_verdict_error():
    v = nuclei_verdict(None, NucleiError("docker not found"))
    assert v.verdict == "unsure"
    assert v.confidence == Confidence.LOW
    assert "docker not found" in v.reason


@pytest.mark.asyncio
async def test_run_nuclei_matched(tmp_path, monkeypatch):
    line = json.dumps({"template-id": "CVE-2021-44228", "matched": True, "matched-at": "http://127.0.0.1"})

    async def _fake_communicate():
        return (line + "\n").encode(), b""

    proc = AsyncMock()
    proc.communicate = _fake_communicate
    proc.returncode = 0
    proc.kill = AsyncMock()
    monkeypatch.setattr(
        "sastrike.live.nuclei.asyncio.create_subprocess_exec",
        AsyncMock(return_value=proc),
    )
    result = await _run(tmp_path)
    assert result.matched is True
    assert result.template_id == "CVE-2021-44228"


@pytest.mark.asyncio
async def test_run_nuclei_no_match(tmp_path, monkeypatch):
    """No match counts as a real negative only with proof the template was loaded."""
    async def _fake_communicate():
        return b"", b"[INF] Templates loaded for current scan: 1\n"

    proc = AsyncMock()
    proc.communicate = _fake_communicate
    proc.returncode = 0
    proc.kill = AsyncMock()
    monkeypatch.setattr(
        "sastrike.live.nuclei.asyncio.create_subprocess_exec",
        AsyncMock(return_value=proc),
    )
    result = await _run(tmp_path)
    assert result.matched is False
    assert result.executed is True


@pytest.mark.asyncio
async def test_run_nuclei_docker_error(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "sastrike.live.nuclei.asyncio.create_subprocess_exec",
        AsyncMock(side_effect=FileNotFoundError("docker not found")),
    )
    with pytest.raises(NucleiError):
        await _run(tmp_path)


@pytest.mark.asyncio
async def test_run_nuclei_nonzero_exit_raises(tmp_path, monkeypatch):
    """Non-zero exit with empty stdout → NucleiError (not "fake")."""
    async def _fake_communicate():
        return b"", b"flag provided but not defined: -json"

    proc = AsyncMock()
    proc.communicate = _fake_communicate
    proc.returncode = 1
    proc.kill = AsyncMock()
    monkeypatch.setattr(
        "sastrike.live.nuclei.asyncio.create_subprocess_exec",
        AsyncMock(return_value=proc),
    )
    with pytest.raises(NucleiError, match="exited 1"):
        await _run(tmp_path)


@pytest.mark.asyncio
async def test_run_nuclei_non_dict_json_line_skipped(tmp_path, monkeypatch):
    """A non-dict JSON line (e.g. a number) is skipped, returns matched=False."""
    async def _fake_communicate():
        return b"123\nnull\n", b""

    proc = AsyncMock()
    proc.communicate = _fake_communicate
    proc.returncode = 0
    proc.kill = AsyncMock()
    monkeypatch.setattr(
        "sastrike.live.nuclei.asyncio.create_subprocess_exec",
        AsyncMock(return_value=proc),
    )
    result = await _run(tmp_path)
    assert result.matched is False


def test_rewrite_url_for_docker_loopback():
    """The container is on the bridge network: loopback URLs point at host.docker.internal on every OS."""
    import sastrike.live.nuclei as nuclei_mod
    rewritten = nuclei_mod._rewrite_url_for_docker("http://127.0.0.1:3000/api")
    assert rewritten == "http://host.docker.internal:3000/api"
    assert nuclei_mod._rewrite_url_for_docker("http://localhost") == "http://host.docker.internal"


def test_rewrite_url_for_docker_leaves_other_hosts():
    import sastrike.live.nuclei as nuclei_mod
    for url in ("https://staging.example.com/x", "http://localhost.example.com/", "http://10.0.0.5:80/"):
        assert nuclei_mod._rewrite_url_for_docker(url) == url
