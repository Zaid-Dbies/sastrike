"""Run-level live verification: iterate all findings in severity order, stop on user request.

Exports
-------
StopRun          – internal sentinel exception (not raised to callers; caught internally).
verify_run       – verify every finding, returning {fingerprint: LiveVerdict} for all of them.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sastrike.contracts.finding import Confidence, Finding, Severity
from sastrike.governor.budget import BudgetPaused
from sastrike.live.audit import LiveAudit
from sastrike.live.client import SafeLiveClient
from sastrike.live.secrets import get_password as _default_get_password
from sastrike.live.targets import LiveTarget
from sastrike.live.verify import LiveVerifyAgent, _make_verdict, _write_verdict, is_severe
from sastrike.live.verify import verify_finding
from sastrike.live.verify_schemas import LiveVerdict

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class StopRun(Exception):
    """Raised internally when the user says 'stop'; caught by verify_run."""


def _sort_key(f: Finding) -> tuple[int, int]:
    """Severe findings first (0), then by descending severity."""
    severe_bit = 0 if is_severe(f) else 1
    return (severe_bit, _SEVERITY_ORDER.get(f.severity, 99))


async def verify_run(
    agent: LiveVerifyAgent,
    findings: list[Finding],
    target: LiveTarget,
    client: SafeLiveClient,
    audit: LiveAudit,
    *,
    pause: Callable[[str], bool],
    get_password: Callable[[str, str], str | None] = _default_get_password,
) -> dict[str, LiveVerdict]:
    """Verify all findings in severity order.

    For each finding:
    - Resets the client's per-finding counters.
    - Calls verify_finding with a wrapped pause that tracks whether the user said "stop".
    - If stop is detected after a finding completes, marks every remaining finding "skipped"
      (writing their verdict files) and returns.

    Returns a mapping ``{fingerprint: LiveVerdict}`` for every finding.
    """
    sorted_findings = sorted(findings, key=_sort_key)
    verdicts: dict[str, LiveVerdict] = {}

    for idx, finding in enumerate(sorted_findings):
        stop_flag: list[bool] = [False]

        def _wrapped_pause(msg: str, _flag: list[bool] = stop_flag) -> bool:
            result = pause(msg)
            if not result:
                _flag[0] = True
            return result

        client.reset_finding_counters()
        try:
            verdict = await verify_finding(
                agent, finding, target, client, audit,
                pause=_wrapped_pause,
                get_password=get_password,
            )
        except BudgetPaused:
            # Budget exhausted — record this finding as unsure and all remaining as skipped.
            verdict = _make_verdict("unsure", finding, "budget exhausted", confidence=Confidence.LOW)
            _write_verdict(audit, finding, verdict)
            verdicts[finding.fingerprint] = verdict
            for remaining in sorted_findings[idx + 1:]:
                skipped = _make_verdict("skipped", remaining, "budget exhausted",
                                        confidence=Confidence.LOW)
                _write_verdict(audit, remaining, skipped)
                verdicts[remaining.fingerprint] = skipped
            break
        except Exception as exc:
            # Backstop: verify_finding should never raise (it catches internally), but if it
            # does, record unsure and stop the run rather than crashing.
            verdict = _make_verdict("unsure", finding, f"unhandled: {exc}", confidence=Confidence.LOW)
            _write_verdict(audit, finding, verdict)
            stop_flag[0] = True
        verdicts[finding.fingerprint] = verdict

        if stop_flag[0]:
            # User said stop — mark every remaining finding skipped and halt.
            for remaining in sorted_findings[idx + 1:]:
                skipped = _make_verdict("skipped", remaining, "run stopped by user",
                                        confidence=Confidence.LOW)
                _write_verdict(audit, remaining, skipped)
                verdicts[remaining.fingerprint] = skipped
            break

    return verdicts


def stamp_verdict(finding: Finding, verdict: LiveVerdict, redactor: Any = None) -> Finding:
    """Return a copy of *finding* with the live verdict stored in ``extra``.
    If *redactor* is provided, ``live_reason`` is redacted before being stored."""
    extra = dict(finding.extra)
    extra["live_verdict"] = verdict.verdict
    if redactor is not None:
        reason = redactor.redact_text(verdict.reason, path="live/verdict").redacted_text
    else:
        reason = verdict.reason
    extra["live_reason"] = reason
    extra["live_proof_index"] = verdict.proof_step_index
    return finding.model_copy(update={"extra": extra})


def stamp_all(findings: list[Finding], verdicts: dict[str, LiveVerdict],
              redactor: Any = None) -> list[Finding]:
    """Stamp each finding whose fingerprint appears in *verdicts*; others are returned unchanged."""
    return [
        stamp_verdict(f, verdicts[f.fingerprint], redactor) if f.fingerprint in verdicts else f
        for f in findings
    ]
