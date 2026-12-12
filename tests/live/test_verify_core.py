import httpx

from sastrike.config import LiveConfig, RedactionConfig
from sastrike.contracts.finding import Confidence, Severity
from sastrike.live.audit import LiveAudit
from sastrike.live.client import SafeLiveClient
from sastrike.live.targets import LiveTarget
from sastrike.live.verify import LiveVerifyAgent, is_severe, verify_finding
from sastrike.live.verify_schemas import LiveVerdict, LiveVerifyPlan, PlannedStep
from sastrike.redaction import Redactor


def _finding(**kw):
    from sastrike.contracts.finding import Engine, Finding, Location
    base = dict(id="i1", fingerprint="fp1", fingerprint_loc="fp1l", engine=Engine.AI_SAST,
                rule_id="r", category="idor", title="t", description="d",
                severity=Severity.HIGH, confidence=Confidence.MEDIUM,
                location=Location(path="app/X.php", start_line=10), snippet="code", run_id="run1")
    base.update(kw)
    return Finding(**base)


def _client(handler):
    t = LiveTarget(name="lab", url="http://127.0.0.1:8000", kind="local")
    return t, SafeLiveClient(t, LiveConfig(), transport=httpx.MockTransport(handler),
                             resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)


def _agent_with(plan: LiveVerifyPlan, verdict: LiveVerdict) -> LiveVerifyAgent:
    class _Bus:
        def emit(self, *a, **k): pass
    a = LiveVerifyAgent("live-verify", "Live tester", bus=_Bus(), router=None)
    async def _plan(*a2, **k2): return plan
    async def _judge(*a2, **k2): return verdict
    a.plan = _plan  # type: ignore
    a.judge = _judge  # type: ignore
    return a


def test_severe_flags():
    assert is_severe(_finding(severity=Severity.LOW, category="idor")) is True   # category severe
    assert is_severe(_finding(severity=Severity.HIGH, category="info-leak")) is True  # severity severe
    assert is_severe(_finding(severity=Severity.LOW, category="info-leak")) is False


def test_get_only_plan_runs_and_returns_verdict(tmp_path):
    t, c = _client(lambda r: httpx.Response(200, text="user 3 data"))
    audit = LiveAudit(tmp_path, Redactor(RedactionConfig()))
    plan = LiveVerifyPlan(steps=[PlannedStep(path="/api/user/3", note="read other user")],
                          proof_expectation="200 with user 3 data")
    verdict = LiveVerdict(verdict="real", reason="got user 3", proof_step_index=0, confidence=Confidence.HIGH)
    agent = _agent_with(plan, verdict)
    paused = []
    import asyncio
    v = asyncio.run(verify_finding(agent, _finding(), t, c, audit,
                                   pause=lambda msg: paused.append(msg) or True))
    assert v.verdict == "real"
    # severe + real => a pause was requested
    assert any("Continue the run" in m for m in paused)
    assert (tmp_path / "live" / "fp1.json").exists()


def test_stop_at_state_change_marks_skipped(tmp_path):
    sent = []
    def handler(r):
        sent.append(r); return httpx.Response(200)
    t, c = _client(handler)
    audit = LiveAudit(tmp_path, Redactor(RedactionConfig()))
    plan = LiveVerifyPlan(steps=[PlannedStep(method="POST", path="/x", state_changing=True, note="submit")],
                          proof_expectation="x")
    agent = _agent_with(plan, LiveVerdict(verdict="fake", reason="n", confidence=Confidence.LOW))
    import asyncio
    v = asyncio.run(verify_finding(agent, _finding(), t, c, audit, pause=lambda msg: False))
    assert v.verdict == "skipped"
    assert (tmp_path / "live" / "fp1.json").exists(), "skipped verdict should still be written to disk"
    assert sent == []  # nothing sent after the user said stop


def test_no_credentials_yields_unsure(tmp_path):
    t, c = _client(lambda r: httpx.Response(200))
    audit = LiveAudit(tmp_path, Redactor(RedactionConfig()))
    plan = LiveVerifyPlan(steps=[PlannedStep(path="/me", account_label="user_a", note="authed")],
                          proof_expectation="x", needs_auth=True)
    agent = _agent_with(plan, LiveVerdict(verdict="unsure", reason="n", confidence=Confidence.LOW))
    import asyncio
    v = asyncio.run(verify_finding(agent, _finding(), t, c, audit,
                                   pause=lambda m: True, get_password=lambda tgt, lbl: None))
    assert v.verdict == "unsure"


def test_no_login_recipe_blocks_account_step(tmp_path):
    """A step that requires a login but the target has no login recipe must be BLOCKED, not sent."""
    t = LiveTarget(name="lab", url="http://127.0.0.1:8000", kind="local")  # no login=
    sent = []
    def handler(r):
        sent.append(r); return httpx.Response(200)
    c = SafeLiveClient(t, LiveConfig(), transport=httpx.MockTransport(handler),
                       resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)
    audit = LiveAudit(tmp_path, Redactor(RedactionConfig()))
    plan = LiveVerifyPlan(steps=[PlannedStep(path="/me", account_label="user_a", note="authed")],
                          proof_expectation="x", needs_auth=True)
    agent = _agent_with(plan, LiveVerdict(verdict="unsure", reason="n", confidence=Confidence.LOW))
    import asyncio
    v = asyncio.run(verify_finding(agent, _finding(), t, c, audit, pause=lambda m: True,
                                   get_password=lambda tgt, lbl: "pass"))
    assert sent == []  # nothing sent — no login recipe on target
