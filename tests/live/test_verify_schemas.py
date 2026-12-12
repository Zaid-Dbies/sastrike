import pytest
from pydantic import ValidationError

from sastrike.live.verify_schemas import LiveVerdict, LiveVerifyPlan, PlannedStep


def test_planned_step_defaults():
    s = PlannedStep(path="/api/user/2/grades", note="read another user's grades")
    assert s.method == "GET" and s.state_changing is False and s.destructive is False
    assert s.account_label is None


def test_plan_caps_steps_at_ten():
    steps = [PlannedStep(path=f"/x/{i}", note="n") for i in range(10)]
    LiveVerifyPlan(steps=steps, proof_expectation="200 with other user's data")
    with pytest.raises(ValidationError):
        LiveVerifyPlan(steps=steps + [PlannedStep(path="/x/10", note="n")], proof_expectation="x")


def test_verdict_kinds():
    from sastrike.contracts.finding import Confidence
    v = LiveVerdict(verdict="real", reason="returned user 3's record while logged in as user 2",
                    proof_step_index=1, confidence=Confidence.HIGH)
    assert v.verdict == "real"
    with pytest.raises(ValidationError):
        LiveVerdict(verdict="maybe", reason="x", confidence=Confidence.LOW)
