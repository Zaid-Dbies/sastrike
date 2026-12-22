"""A scan failed in its last AI step with "agent 'auditor' did not return structured output after 5
turns". Two things were wrong:

1. After its tool turns were used up, a model had exactly one chance to answer. An answer that broke
   the required shape was not sent back for correction, although every backend already writes the
   reason into the conversation for that purpose.
2. In the Auditor one unreadable answer failed the whole scan, and every finding of that scan with it.
   The scanner step has always isolated such a failure to the unit it happened in."""

from __future__ import annotations

import functools
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from test_other_backends import Verdict, _call, _chat_reply, _msgs, _read_handler, _router
from test_resume_after_rejection import _finding, _Run, _verdict

from sastrike.agents import auditor_runner
from sastrike.agents.auditor import AuditorAgent, batch_clusters
from sastrike.agents.schemas import AuditResult
from sastrike.contracts.finding import Finding, FindingStatus
from sastrike.governor.budget import BudgetPaused
from sastrike.router.chat_backend import SUBMIT_TOOL
from sastrike.router.common import ModelRefusedError, NoAnswerError

GOOD = '{"ok": true, "note": "done"}'
TOO_LONG = '{"ok": true, "note": "this note is far longer than twenty characters"}'


def _loop(monkeypatch, tmp_path: Path, replies):
    router = _router(tmp_path, "gemini", "gemini-4-carbon", gemini_api_key="k")
    backend = router._backend_for(router.config_for("sast"))
    create = AsyncMock(side_effect=replies)
    monkeypatch.setattr(backend._client.chat.completions, "create", create)

    async def run():
        return await router.complete_with_tools(
            agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict, tools=[_read_handler([])], max_turns=1
        )

    return run, create


async def test_a_last_answer_that_breaks_the_shape_is_sent_back_once(monkeypatch, tmp_path: Path) -> None:
    run, create = _loop(monkeypatch, tmp_path, [
        _chat_reply(calls=[_call("read_file", '{"path": "a.py"}', "c1")]),
        _chat_reply(calls=[_call(SUBMIT_TOOL, TOO_LONG, "c2")]),
        _chat_reply(calls=[_call(SUBMIT_TOOL, GOOD, "c3")]),
    ])

    result = await run()

    assert result.parsed == Verdict(ok=True, note="done")
    third = create.await_args_list[2].kwargs
    assert [t["function"]["name"] for t in third["tools"]] == [SUBMIT_TOOL]  # tools stay closed
    assert "not accepted" in third["messages"][-1]["content"] and "note" in third["messages"][-1]["content"]


async def test_two_unreadable_last_answers_end_the_unit_and_say_why(monkeypatch, tmp_path: Path) -> None:
    run, create = _loop(monkeypatch, tmp_path, [
        _chat_reply(calls=[_call("read_file", '{"path": "a.py"}', "c1")]),
        _chat_reply(calls=[_call(SUBMIT_TOOL, TOO_LONG, "c2")]),
        _chat_reply(calls=[_call(SUBMIT_TOOL, TOO_LONG, "c3")]),
    ])

    with pytest.raises(NoAnswerError) as caught:
        await run()

    assert create.await_count == 3
    assert "did not return structured output" in str(caught.value)
    assert "note" in str(caught.value)  # the reason is no longer thrown away


async def test_a_tool_call_on_the_closing_turn_gets_a_reply_before_the_next_try(monkeypatch, tmp_path: Path) -> None:
    """A model that asks for a tool although the tools are closed must not leave a call without a
    reply in the conversation: strict services refuse the next request for that."""
    run, create = _loop(monkeypatch, tmp_path, [
        _chat_reply(calls=[_call("read_file", '{"path": "a.py"}', "c1")]),
        _chat_reply(calls=[_call("read_file", '{"path": "b.py"}', "c2")]),  # the closing turn
        _chat_reply(calls=[_call(SUBMIT_TOOL, GOOD, "c3")]),
    ])

    assert (await run()).parsed.ok is True

    sent = create.await_args_list[2].kwargs["messages"]
    asked = {c["id"] for m in sent if m.get("role") == "assistant" for c in m.get("tool_calls") or []}
    answered = {m["tool_call_id"] for m in sent if m.get("role") == "tool"}
    assert "c2" in asked and asked <= answered
    closed = next(m for m in sent if m.get("role") == "tool" and m["tool_call_id"] == "c2")
    assert "closed" in closed["content"]


# ------------------------------------------------------------------------------------ the Auditor


class _Bus:
    def __init__(self) -> None:
        self.messages: list[str] = []

    def emit(self, kind, *, agent: str | None = None, **payload) -> None:
        if "message" in payload:
            self.messages.append(str(payload["message"]))


def _audit_run(tmp_path: Path, monkeypatch, n: int = 4):
    run_dir = tmp_path / "run"
    (run_dir / "redacted").mkdir(parents=True)
    findings = [_finding(i) for i in range(n)]
    (run_dir / "findings.jsonl").write_text("".join(f.model_dump_json() + "\n" for f in findings), encoding="utf-8")
    monkeypatch.setattr(auditor_runner, "batch_clusters", functools.partial(batch_clusters, max_per_batch=n))
    monkeypatch.setattr(auditor_runner, "build_tools", lambda *a, **k: [])
    run = _Run(run_dir)
    run.bus = _Bus()
    return run


def _fake_auditor(monkeypatch, *, unreadable: set[str], error: Exception):
    """An Auditor whose answer cannot be read whenever the batch holds one of `unreadable`."""
    batches: list[list[str]] = []

    async def fake_audit(self, clusters, db, redacted_root, *, tools=None, cache_key=None) -> AuditResult:
        ids = [c.canonical.id for c in clusters]
        batches.append(ids)
        if unreadable & set(ids):
            raise error
        return AuditResult(verdicts=[_verdict(c, "true_positive") for c in clusters])

    monkeypatch.setattr(AuditorAgent, "audit", fake_audit)
    return batches


def _by_id(findings: list[Finding]) -> dict[str, Finding]:
    return {f.id: f for f in findings}


@pytest.mark.parametrize("error", [
    NoAnswerError("agent 'auditor' did not return structured output after 5 turns"),
    ModelRefusedError("The model service declined this request (content filter)."),
])
async def test_one_unreadable_answer_does_not_fail_the_scan(tmp_path: Path, monkeypatch, error: Exception) -> None:
    run = _audit_run(tmp_path, monkeypatch)
    batches = _fake_auditor(monkeypatch, unreadable={"f2"}, error=error)

    result = _by_id(await auditor_runner.run_auditor(run, db=None, aset=None))

    # the batch is cut in half until the one group the Auditor cannot answer for is alone
    assert batches == [["f0", "f1", "f2", "f3"], ["f0", "f1"], ["f2", "f3"], ["f2"], ["f3"]]
    assert {i: result[i].status for i in ("f0", "f1", "f3")} == dict.fromkeys(("f0", "f1", "f3"), FindingStatus.VALIDATED)
    assert all(result[i].validation_note == "fake" for i in ("f0", "f1", "f3"))  # they did get a verdict
    assert result["f2"].status == FindingStatus.UNVERIFIED
    assert "no verdict" in (result["f2"].validation_note or "")
    assert any("could not give a verdict for 1" in m for m in run.bus.messages)


async def test_once_the_audit_is_over_a_group_with_no_verdict_is_not_asked_about_again(tmp_path: Path, monkeypatch) -> None:
    """Asking again after the person has approved the findings would confirm a finding that nobody
    is shown and no report lists. Once the audit has finished, no verdict is the group's result."""
    run = _audit_run(tmp_path, monkeypatch)
    _fake_auditor(monkeypatch, unreadable={"f2"}, error=NoAnswerError("no answer"))
    await auditor_runner.run_auditor(run, db=None, aset=None)

    later = _fake_auditor(monkeypatch, unreadable=set(), error=NoAnswerError("unused"))
    result = _by_id(await auditor_runner.run_auditor(_Run(run.run_dir), db=None, aset=None))

    assert later == []  # no paid call on resume
    assert result["f2"].status == FindingStatus.UNVERIFIED  # still listed for the person to judge
    assert not any("asks again" in m for m in run.bus.messages)


async def test_a_group_with_no_verdict_is_asked_about_again_when_the_audit_was_cut_short(tmp_path: Path, monkeypatch) -> None:
    run = _audit_run(tmp_path, monkeypatch)
    paused = BudgetPaused(spent_usd=1.0, reserved_usd=0.0, budget_usd=1.0, requested_usd=0.1, agent="auditor", phase="audit")

    async def no_answer_then_the_limit(self, clusters, db, redacted_root, *, tools=None, cache_key=None) -> AuditResult:
        ids = [c.canonical.id for c in clusters]
        if "f2" in ids:
            raise NoAnswerError("no answer")
        if ids == ["f3"]:
            raise paused
        return AuditResult(verdicts=[_verdict(c, "true_positive") for c in clusters])

    monkeypatch.setattr(AuditorAgent, "audit", no_answer_then_the_limit)
    with pytest.raises(BudgetPaused):
        await auditor_runner.run_auditor(run, db=None, aset=None)

    later = _fake_auditor(monkeypatch, unreadable=set(), error=NoAnswerError("unused"))
    result = _by_id(await auditor_runner.run_auditor(_Run(run.run_dir), db=None, aset=None))

    assert later == [["f2", "f3"]]  # the audit had not finished: both open groups, nothing twice
    assert result["f2"].status == FindingStatus.VALIDATED


async def test_a_spending_limit_still_pauses_the_audit(tmp_path: Path, monkeypatch) -> None:
    run = _audit_run(tmp_path, monkeypatch)
    paused = BudgetPaused(spent_usd=1.0, reserved_usd=0.0, budget_usd=1.0, requested_usd=0.1, agent="auditor", phase="audit")
    _fake_auditor(monkeypatch, unreadable={"f0"}, error=paused)

    with pytest.raises(BudgetPaused):
        await auditor_runner.run_auditor(run, db=None, aset=None)


async def test_an_error_that_is_not_about_the_answer_is_not_hidden(tmp_path: Path, monkeypatch) -> None:
    run = _audit_run(tmp_path, monkeypatch)
    _fake_auditor(monkeypatch, unreadable={"f0"}, error=ConnectionError("the service cannot be reached"))

    with pytest.raises(ConnectionError):
        await auditor_runner.run_auditor(run, db=None, aset=None)
