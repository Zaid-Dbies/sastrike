"""One gate for live: Nuclei goes through the same safety rules as the safe client; the
request that trips SiteHurtError is audited before the raise; a timeout pauses instead of being
silently dropped. No Docker needed: the argv builder and the pre-checks are pure functions."""
from __future__ import annotations

import asyncio
import json
from itertools import pairwise
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from sastrike.config import LiveConfig, RedactionConfig
from sastrike.contracts.finding import Confidence, Engine, Finding, Location, Severity
from sastrike.live.audit import LiveAudit
from sastrike.live.client import PlannedRequest, SafeLiveClient, SiteHurtError
from sastrike.live.nuclei import (
    NucleiRefused,
    NucleiSettings,
    build_nuclei_argv,
    load_nuclei_settings,
    nuclei_precheck,
    run_nuclei,
)
from sastrike.live.targets import LiveTarget
from sastrike.live.verify import LiveVerifyAgent, verify_finding
from sastrike.live.verify_schemas import LiveVerdict, LiveVerifyPlan, PlannedStep
from sastrike.redaction import Redactor

REPO_CONFIG = Path(__file__).resolve().parents[1] / "config"


def _settings() -> NucleiSettings:
    return load_nuclei_settings(REPO_CONFIG)


def _local() -> LiveTarget:
    return LiveTarget(name="lab", url="http://127.0.0.1:8080", kind="local")


def _prod() -> LiveTarget:
    return LiveTarget(name="shop", url="https://shop.example.com", kind="production")


def _audit(tmp_path: Path) -> LiveAudit:
    return LiveAudit(tmp_path, Redactor(RedactionConfig()))


def _audit_lines(tmp_path: Path) -> list[dict]:
    p = tmp_path / "live" / "requests.jsonl"
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


def _cve_finding() -> Finding:
    return Finding(
        id="01HQ0000000000000000000001", fingerprint="a" * 64, fingerprint_loc="b" * 64,
        engine=Engine.OPENGREP, rule_id="CVE-2021-44228", category="rce", title="Log4Shell",
        description="log4j RCE", severity=Severity.CRITICAL, confidence=Confidence.HIGH,
        location=Location(path="pom.xml", start_line=1), snippet="log4j-core", run_id="r",
    )


# ---------------------------------------------------------------- config / argv (pure) ----------

def test_engines_yaml_pins_nuclei_image_by_digest():
    s = _settings()
    assert "@sha256:" in s.image
    assert not s.image.endswith(":latest")
    assert {"intrusive", "dos", "fuzz"} <= set(s.exclude_tags)


def test_unpinned_image_is_rejected():
    with pytest.raises(ValueError):
        NucleiSettings(image="projectdiscovery/nuclei:latest")


def test_safety_tags_cannot_be_dropped_by_config():
    s = NucleiSettings(image=_settings().image, exclude_tags=["intrusive"])
    assert {"intrusive", "dos", "fuzz"} <= set(s.exclude_tags)


def test_argv_uses_bridge_network_not_host():
    argv = build_nuclei_argv("CVE-2021-44228", "http://127.0.0.1:8080", settings=_settings(),
                             live_cfg=LiveConfig(requests_per_second=2.0), container_name="c1")
    joined = " ".join(argv)
    assert "--network host" not in joined
    _no_network_host(argv)
    assert "--add-host=host.docker.internal:host-gateway" in argv
    # URL rewritten so the container reaches the host's loopback lab
    assert argv[argv.index("-u") + 1] == "http://host.docker.internal:8080"


def test_argv_excludes_intrusive_templates_and_rate_limits_from_config():
    argv = build_nuclei_argv("CVE-2021-44228", "http://127.0.0.1:8080", settings=_settings(),
                             live_cfg=LiveConfig(requests_per_second=2.0, request_timeout_s=10),
                             container_name="c1")
    assert argv[argv.index("-exclude-tags") + 1] == "intrusive,dos,fuzz"
    assert argv[argv.index("-rate-limit") + 1] == "2"
    assert argv[argv.index("-timeout") + 1] == "10"
    assert "-max-host-error" in argv
    assert _settings().image in argv
    assert "projectdiscovery/nuclei:latest" not in argv


def _no_network_host(argv) -> None:
    argv = list(argv)
    assert "--network=host" not in argv
    assert all(pair != ("--network", "host") for pair in pairwise(argv))


def test_sub_one_rps_is_expressed_per_minute_never_faster():
    argv = build_nuclei_argv("CVE-1", "http://127.0.0.1:8080", settings=_settings(),
                             live_cfg=LiveConfig(requests_per_second=0.5), container_name="c1")
    assert argv[argv.index("-rate-limit") + 1] == "30"
    assert argv[argv.index("-rate-limit-duration") + 1] == "1m"


def test_rps_at_or_above_one_is_per_second():
    argv = build_nuclei_argv("CVE-1", "http://127.0.0.1:8080", settings=_settings(),
                             live_cfg=LiveConfig(requests_per_second=2.0), container_name="c1")
    assert argv[argv.index("-rate-limit") + 1] == "2"
    assert "-rate-limit-duration" not in argv


def test_argv_logs_template_count_so_a_non_run_is_detectable():
    argv = build_nuclei_argv("CVE-1", "http://127.0.0.1:8080", settings=_settings(),
                             live_cfg=LiveConfig(), container_name="c1")
    assert "-silent" not in argv  # -silent hides "Templates loaded for current scan: N"
    assert "-nc" in argv


# ---------------------------------------------------------------- pre-checks -------------------

def test_unregistered_origin_is_refused():
    reason = nuclei_precheck(_local(), "http://evil.example.com:8080", pause=lambda m: True)
    assert reason is not None and "origin" in reason


def test_registered_local_origin_passes_without_pause():
    asked: list[str] = []
    assert nuclei_precheck(_local(), "http://127.0.0.1:8080/", pause=lambda m: asked.append(m) or True) is None
    assert asked == []


def test_production_target_pauses_and_declines():
    asked: list[str] = []
    reason = nuclei_precheck(_prod(), _prod().url, pause=lambda m: asked.append(m) or False)
    assert asked and "production" in asked[0].lower()
    assert reason is not None


def test_production_target_runs_only_if_user_says_yes():
    assert nuclei_precheck(_prod(), _prod().url, pause=lambda m: True) is None


@pytest.mark.asyncio
async def test_run_nuclei_refused_never_starts_docker(tmp_path, monkeypatch):
    spawn = AsyncMock()
    monkeypatch.setattr("sastrike.live.nuclei.asyncio.create_subprocess_exec", spawn)
    with pytest.raises(NucleiRefused):
        await run_nuclei("CVE-2021-44228", _prod(), live_cfg=LiveConfig(), settings=_settings(),
                         audit=_audit(tmp_path), fingerprint="fp", pause=lambda m: False)
    spawn.assert_not_called()


@pytest.mark.asyncio
async def test_run_nuclei_writes_audit_lines_before_and_after(tmp_path, monkeypatch):
    line = json.dumps({"template-id": "CVE-2021-44228", "matched-at": "http://host.docker.internal:8080"})
    seen: list[tuple] = []

    async def _spawn(*argv, **kw):
        # the "before" audit line is already on disk when docker starts
        seen.append(tuple(argv))
        assert any(r["kind"] == "nuclei_start" for r in _audit_lines(tmp_path))
        proc = AsyncMock()
        proc.communicate = AsyncMock(return_value=((line + "\n").encode(), b""))
        proc.returncode = 0
        return proc

    monkeypatch.setattr("sastrike.live.nuclei.asyncio.create_subprocess_exec", _spawn)
    audit = _audit(tmp_path)
    res = await run_nuclei("CVE-2021-44228", _local(), live_cfg=LiveConfig(), settings=_settings(),
                           audit=audit, fingerprint="fp", pause=lambda m: True)
    audit.close()
    assert res.matched is True
    _no_network_host(seen[0])
    rows = _audit_lines(tmp_path)
    start = next(r for r in rows if r["kind"] == "nuclei_start")
    done = next(r for r in rows if r["kind"] == "nuclei_done")
    assert start["target_origin"] == "http://127.0.0.1:8080"
    assert start["template_id"] == "CVE-2021-44228"
    assert start["exclude_tags"] == "intrusive,dos,fuzz"
    assert start["rate_limit"] == 2
    assert done["matches"] == 1 and done["exit_code"] == 0


# ---------------------------------------------------------------- "fake" needs proof it ran ----

def _fake_proc(stdout: bytes, stderr: bytes, rc: int = 0):
    proc = AsyncMock()
    proc.communicate = AsyncMock(return_value=(stdout, stderr))
    proc.returncode = rc
    return proc


async def _nuclei_verdict_for(tmp_path, monkeypatch, stderr: bytes):
    from sastrike.live.nuclei import nuclei_verdict
    monkeypatch.setattr("sastrike.live.nuclei.asyncio.create_subprocess_exec",
                        AsyncMock(return_value=_fake_proc(b"", stderr)))
    audit = _audit(tmp_path)
    res = await run_nuclei("CVE-2021-44228", _local(), live_cfg=LiveConfig(), settings=_settings(),
                           audit=audit, fingerprint="fp", pause=lambda m: True)
    audit.close()
    return res, nuclei_verdict(res, None)


@pytest.mark.asyncio
@pytest.mark.parametrize("stderr", [
    b"[WRN] No templates provided for scan\n",
    b"[INF] Templates loaded for current scan: 0\n",
    b"",  # no evidence at all
    (b"[INF] Templates loaded for current scan: 1\n"
     b"[WRN] [host.docker.internal:8080] Skipped host.docker.internal:8080 from target list as found unresponsive 3 times\n"),
])
async def test_template_not_proven_run_is_never_fake(tmp_path, monkeypatch, stderr):
    res, v = await _nuclei_verdict_for(tmp_path, monkeypatch, stderr)
    assert res.matched is False and res.executed is False
    assert v.verdict != "fake"
    assert v.verdict == "unsure"
    assert "template not run" in v.reason


@pytest.mark.asyncio
async def test_template_loaded_and_no_match_is_fake(tmp_path, monkeypatch):
    res, v = await _nuclei_verdict_for(
        tmp_path, monkeypatch, b"[INF] Templates loaded for current scan: 1\n")
    assert res.executed is True
    assert v.verdict == "fake"
    done = next(r for r in _audit_lines(tmp_path) if r["kind"] == "nuclei_done")
    assert done["templates_loaded"] == 1


# ---------------------------------------------------------------- verify_finding CVE path -------

def test_verify_finding_cve_on_production_pauses_and_skips(tmp_path, monkeypatch):
    spawn = AsyncMock()
    monkeypatch.setattr("sastrike.live.nuclei.asyncio.create_subprocess_exec", spawn)
    asked: list[str] = []
    v = asyncio.run(verify_finding(None, _cve_finding(), _prod(), None, _audit(tmp_path),  # type: ignore[arg-type]
                                   pause=lambda m: asked.append(m) or False))
    assert asked and "production" in asked[0].lower()
    assert v.verdict == "skipped"
    spawn.assert_not_called()


# ---------------------------------------------------------------- site-hurt / timeout ----------

def _client(handler, cfg: LiveConfig | None = None) -> tuple[LiveTarget, SafeLiveClient]:
    t = _local()
    return t, SafeLiveClient(t, cfg or LiveConfig(), transport=httpx.MockTransport(handler),
                             resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)


def test_site_hurt_request_is_audited_before_raise(tmp_path):
    _, c = _client(lambda r: httpx.Response(500, text="boom"))
    audit = _audit(tmp_path)
    req = PlannedRequest(method="GET", url="http://127.0.0.1:8080/third")
    sink = lambda rec: audit.write("fp", rec)
    c.send(PlannedRequest(method="GET", url="http://127.0.0.1:8080/first"), audit_sink=sink)
    c.send(PlannedRequest(method="GET", url="http://127.0.0.1:8080/second"), audit_sink=sink)
    with pytest.raises(SiteHurtError) as ei:
        c.send(req, audit_sink=sink)
    audit.close()
    rows = _audit_lines(tmp_path)
    assert any(r["request"]["url"].endswith("/third") and r["status"] == 500 for r in rows)
    assert ei.value.record is not None and ei.value.record.status == 500


def test_slow_reply_site_hurt_is_audited_before_raise(tmp_path, monkeypatch):
    from types import SimpleNamespace
    ticks = iter([0.0, 100.0])
    t = _local()
    c = SafeLiveClient(t, LiveConfig(request_timeout_s=1.0),
                       transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None, clock=lambda: 0.0)
    # only the client module's view of `time` is faked: the reply "took" 100 s
    monkeypatch.setattr("sastrike.live.client.time", SimpleNamespace(monotonic=lambda: next(ticks)))
    audit = _audit(tmp_path)
    with pytest.raises(SiteHurtError):
        c.send(PlannedRequest(method="GET", url="http://127.0.0.1:8080/slow"),
               audit_sink=lambda rec: audit.write("fp", rec))
    audit.close()
    assert any(r["request"]["url"].endswith("/slow") for r in _audit_lines(tmp_path))


def _agent(plan: LiveVerifyPlan) -> LiveVerifyAgent:
    class _Bus:
        def emit(self, *a, **k): pass
    a = LiveVerifyAgent("live-verify", "Live tester", bus=_Bus(), router=None)

    async def _plan(*a2, **k2): return plan

    async def _judge(*a2, **k2):
        return LiveVerdict(verdict="fake", reason="ok", proof_step_index=None, confidence=Confidence.LOW)
    a.plan = _plan  # type: ignore[method-assign]
    a.judge = _judge  # type: ignore[method-assign]
    return a


def _web_finding() -> Finding:
    return Finding(
        id="i1", fingerprint="fp1", fingerprint_loc="fp1l", engine=Engine.AI_SAST, rule_id="r",
        category="info-leak", title="t", description="d", severity=Severity.LOW,
        confidence=Confidence.MEDIUM, location=Location(path="app/X.php", start_line=10),
        snippet="code", run_id="run1",
    )


def test_site_hurt_in_verify_finding_is_in_audit_log(tmp_path):
    t, c = _client(lambda r: httpx.Response(500))
    plan = LiveVerifyPlan(steps=[PlannedStep(path=f"/p{i}", note="n") for i in range(3)],
                          proof_expectation="x")
    v = asyncio.run(verify_finding(_agent(plan), _web_finding(), t, c, _audit(tmp_path),
                                   pause=lambda m: False))
    assert v.verdict == "skipped"
    urls = [r["request"]["url"] for r in _audit_lines(tmp_path)]
    assert any(u.endswith("/p2") for u in urls)  # the request that tripped site-hurt


def test_timeout_pauses_with_timeout_reason_and_stops_on_no(tmp_path):
    def handler(r):
        raise httpx.ReadTimeout("slow", request=r)
    t, c = _client(handler)
    plan = LiveVerifyPlan(steps=[PlannedStep(path="/slow", note="n")], proof_expectation="x")
    asked: list[str] = []
    v = asyncio.run(verify_finding(_agent(plan), _web_finding(), t, c, _audit(tmp_path),
                                   pause=lambda m: asked.append(m) or False))
    assert asked == ["request timed out; continue?"]
    assert v.verdict == "skipped"
    assert "timeout" in v.reason
    assert any(r["request"]["url"].endswith("/slow") and r["reason"] == "timeout"
               for r in _audit_lines(tmp_path))


def test_timeout_then_continue_goes_on_to_next_step(tmp_path):
    calls: list[str] = []

    def handler(r):
        calls.append(r.url.path)
        if r.url.path == "/slow":
            raise httpx.ConnectTimeout("slow", request=r)
        return httpx.Response(200, text="ok")
    t, c = _client(handler)
    plan = LiveVerifyPlan(steps=[PlannedStep(path="/slow", note="n"), PlannedStep(path="/ok", note="n")],
                          proof_expectation="x")
    v = asyncio.run(verify_finding(_agent(plan), _web_finding(), t, c, _audit(tmp_path),
                                   pause=lambda m: True))
    assert calls == ["/slow", "/ok"]
    assert v.verdict == "fake"  # judged, not an "error during verification" unsure
