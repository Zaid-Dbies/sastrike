from sastrike.contracts.finding import Confidence, Engine, Finding, Location, Severity
from sastrike.live.verify_run import stamp_verdict
from sastrike.live.verify_schemas import LiveVerdict


def _f():
    return Finding(id="i", fingerprint="fp", fingerprint_loc="fpl", engine=Engine.AI_SAST, rule_id="r",
                   category="idor", title="t", description="d", severity=Severity.HIGH,
                   confidence=Confidence.HIGH, location=Location(path="a.php", start_line=1),
                   snippet="c", run_id="run1")


def test_stamp_puts_verdict_in_extra():
    v = LiveVerdict(verdict="real", reason="got other user's data", proof_step_index=0, confidence=Confidence.HIGH)
    out = stamp_verdict(_f(), v)
    assert out.extra["live_verdict"] == "real"
    assert "other user" in out.extra["live_reason"]
    assert out.extra["live_proof_index"] == 0
    # original unchanged (copy semantics)
    assert "live_verdict" not in _f().extra
