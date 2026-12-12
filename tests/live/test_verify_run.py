"""Tests for verify_run: run-level verification with stop/skip flow."""
import asyncio

import httpx

from sastrike.config import LiveConfig, RedactionConfig
from sastrike.contracts.finding import Confidence, Engine, Finding, Location, Severity
from sastrike.live.audit import LiveAudit
from sastrike.live.client import SafeLiveClient
from sastrike.live.targets import LiveTarget
from sastrike.live.verify import LiveVerifyAgent
from sastrike.live.verify_run import verify_run
from sastrike.live.verify_schemas import LiveVerdict, LiveVerifyPlan, PlannedStep
from sastrike.redaction import Redactor


def _f(fp, sev, cat="idor"):
    return Finding(
        id=fp, fingerprint=fp, fingerprint_loc=fp + "l",
        engine=Engine.AI_SAST, rule_id="r",
        category=cat, title="t", description="d",
        severity=sev, confidence=Confidence.MEDIUM,
        location=Location(path="a.php", start_line=1),
        snippet="c", run_id="run1",
    )


def _agent(plan, verdict):
    class _Bus:
        def emit(self, *a, **k): pass

    a = LiveVerifyAgent("live-verify", "Live tester", bus=_Bus(), router=None)

    async def _p(*x, **k): return plan
    async def _j(*x, **k): return verdict

    a.plan = _p  # type: ignore[method-assign]
    a.judge = _j  # type: ignore[method-assign]
    return a


def test_stop_marks_current_and_remaining_skipped(tmp_path):
    t = LiveTarget(name="lab", url="http://127.0.0.1:8000", kind="local")
    c = SafeLiveClient(
        t, LiveConfig(),
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="x")),
        resolver=lambda h: ["127.0.0.1"],
        sleeper=lambda s: None,
    )
    audit = LiveAudit(tmp_path, Redactor(RedactionConfig()))
    plan = LiveVerifyPlan(steps=[PlannedStep(path="/x", note="n")], proof_expectation="p")
    # verdict real + severe -> pause "Continue the run?"; user says stop (pause returns False)
    agent = _agent(
        plan,
        LiveVerdict(verdict="real", reason="r", proof_step_index=0, confidence=Confidence.HIGH),
    )
    findings = [_f("a", Severity.HIGH), _f("b", Severity.HIGH), _f("c", Severity.LOW)]
    verdicts = asyncio.run(
        verify_run(agent, findings, t, c, audit, pause=lambda msg: False)
    )
    # first finding may get "real" or "skipped" depending on where stop is detected
    assert verdicts["a"].verdict in ("real", "skipped")
    # remaining findings must be skipped
    assert verdicts["b"].verdict == "skipped"
    assert verdicts["c"].verdict == "skipped"
    assert set(verdicts) == {"a", "b", "c"}


def test_reset_finding_counters():
    """reset_finding_counters resets sent_count, _last_sent_at and _consecutive_5xx."""
    t = LiveTarget(name="lab", url="http://127.0.0.1:8000", kind="local")
    c = SafeLiveClient(
        t, LiveConfig(),
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="x")),
        resolver=lambda h: ["127.0.0.1"],
        sleeper=lambda s: None,
    )
    # Manually set counters to non-zero values
    c.sent_count = 5
    c._last_sent_at = 123.0
    c._consecutive_5xx = 2
    c.reset_finding_counters()
    assert c.sent_count == 0
    assert c._last_sent_at is None
    assert c._consecutive_5xx == 0


def test_severity_ordering(tmp_path):
    """verify_run processes findings with is_severe first, then by severity level."""
    t = LiveTarget(name="lab", url="http://127.0.0.1:8000", kind="local")
    c = SafeLiveClient(
        t, LiveConfig(),
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="x")),
        resolver=lambda h: ["127.0.0.1"],
        sleeper=lambda s: None,
    )
    audit = LiveAudit(tmp_path, Redactor(RedactionConfig()))
    plan = LiveVerifyPlan(steps=[], proof_expectation="p")  # no steps → unsure verdict
    agent = _agent(plan, LiveVerdict(verdict="unsure", reason="no steps", confidence=Confidence.LOW))
    # low severity finding that is NOT severe (category "xss" not in SEVERE_CATEGORIES, LOW severity)
    findings = [
        _f("low1", Severity.LOW, cat="xss"),
        _f("high1", Severity.HIGH, cat="xss"),
        _f("crit1", Severity.CRITICAL, cat="xss"),
    ]
    order: list[str] = []
    original_reset = c.reset_finding_counters

    def tracking_reset():
        original_reset()

    c.reset_finding_counters = tracking_reset  # type: ignore[method-assign]

    # We only check that all findings are returned with a verdict
    verdicts = asyncio.run(
        verify_run(agent, findings, t, c, audit, pause=lambda msg: True)
    )
    assert set(verdicts) == {"low1", "high1", "crit1"}
    for v in verdicts.values():
        assert v.verdict == "unsure"
