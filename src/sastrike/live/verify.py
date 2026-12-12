"""Live verifier core: plan -> safety classify -> run -> verdict.

`verify_finding` orchestrates the full loop for one finding:
  1. Ask the model to plan a small set of HTTP steps.
  2. For each step, classify -> (login if needed) -> send (with user consent for state-changing steps).
  3. Ask the model to judge the replies and produce a LiveVerdict.
  4. Write the verdict to the audit directory and return it.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin

import httpx

from sastrike.agents.base import Agent
from sastrike.agents.prompt_loader import compose_system_prompt, load_prompt
from sastrike.config import LiveConfig
from sastrike.contracts.finding import Confidence, Finding, Severity
from sastrike.governor.budget import BudgetPaused
from sastrike.live.audit import LiveAudit
from sastrike.live.client import (
    Decision,
    LoginError,
    PlannedRequest,
    RequestRecord,
    SafeLiveClient,
    SiteHurtError,
    VolumeCapError,
)
from sastrike.live.nuclei import (
    NucleiRefused,
    NucleiSettings,
    is_cve_finding,
    load_nuclei_settings,
    nuclei_verdict,
    run_nuclei,
)
from sastrike.live.secrets import get_password as _default_get_password
from sastrike.live.targets import LiveTarget
from sastrike.live.verify_schemas import LiveVerdict, LiveVerifyPlan
from sastrike.router.base import ChatMessage

SEVERE_CATEGORIES: frozenset[str] = frozenset({
    "sqli", "command-injection", "idor", "broken-access-control",
    "missing-auth", "ssrf", "path-traversal", "deserialization",
    "file-upload", "xxe", "lfi",
})


def is_severe(f: Finding) -> bool:
    """True when the finding is HIGH/CRITICAL severity OR its category is in SEVERE_CATEGORIES."""
    return f.severity in (Severity.CRITICAL, Severity.HIGH) or f.category in SEVERE_CATEGORIES


class LiveVerifyAgent(Agent):
    """Plans and judges live HTTP verification steps for one finding at a time."""

    def system_prompt(self) -> str:
        return compose_system_prompt(load_prompt("live_verify.md"))

    async def plan(self, finding: Finding, base_url: str, account_labels: list[str]) -> LiveVerifyPlan:
        # Fix 5: system message always first so the model sees its role.
        messages = [
            ChatMessage(role="system", content=self.system_prompt()),
            ChatMessage(role="user", content=(
                f"Finding category: {finding.category}\n"
                f"Location: {finding.location.path}:{finding.location.start_line}\n"
                f"Severity: {finding.severity}\n"
                f"Snippet:\n{finding.snippet}\n\n"
                f"Base URL: {base_url}\n"
                f"Available accounts: {', '.join(account_labels) or 'none'}\n\n"
                "Return a LiveVerifyPlan."
            )),
        ]
        result = await self.router.complete(
            agent=self.name,
            phase="live-verify",
            messages=messages,
            response_model=LiveVerifyPlan,
        )
        return result.parsed

    async def judge(self, finding: Finding, plan: LiveVerifyPlan,
                    records: list[RequestRecord]) -> LiveVerdict:
        # Wrap each reply body as untrusted before sending to the model.
        steps_text = []
        for i, rec in enumerate(records):
            body = rec.response_body or ""
            safe_body = self.as_untrusted(body, source="live-response")
            steps_text.append(
                f"Step {i}: {rec.request.get('method', 'GET')} {rec.request.get('url', '')}\n"
                f"  Status: {rec.status}\n"
                f"  Body: {safe_body}"
            )
        # Fix 5: system message always first.
        messages = [
            ChatMessage(role="system", content=self.system_prompt()),
            ChatMessage(role="user", content=(
                f"Finding category: {finding.category}\n"
                f"Proof expectation: {plan.proof_expectation}\n\n"
                "Observed steps:\n" + "\n".join(steps_text) + "\n\n"
                "Return a LiveVerdict."
            )),
        ]
        result = await self.router.complete(
            agent=self.name,
            phase="live-verify",
            messages=messages,
            response_model=LiveVerdict,
        )
        return result.parsed


def _username_from_target(target: LiveTarget, label: str) -> str:
    """Resolve a label to a username: check target.accounts first, fall back to label itself."""
    return target.accounts.get(label, label)


def _make_verdict(verdict_kind: str, finding: Finding, reason: str,
                  confidence: Confidence = Confidence.LOW,
                  proof_step_index: int | None = None) -> LiveVerdict:
    return LiveVerdict(
        verdict=verdict_kind,  # type: ignore[arg-type]
        reason=reason,
        proof_step_index=proof_step_index,
        confidence=confidence,
    )


def _write_verdict(audit: LiveAudit, finding: Finding, verdict: LiveVerdict,
                   redactor: Any | None = None) -> None:
    _redactor = redactor or audit._redactor
    redacted_reason = _redactor.redact_text(verdict.reason, path="live/verdict").redacted_text
    data = {
        "verdict": verdict.verdict,
        "reason": redacted_reason,
        "proof_step_index": verdict.proof_step_index,
        "confidence": verdict.confidence,
        "finding_fingerprint": finding.fingerprint,
    }
    audit.verdict_path(finding.fingerprint).write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def _pause_if_real_and_severe(verdict: LiveVerdict, finding: Finding, pause: Callable[[str], bool]) -> None:
    """Proven real + severe: let the user decide whether to continue the run (same rule for the AI
    path and the Nuclei path)."""
    if verdict.verdict == "real" and is_severe(finding):
        pause(f"Proven REAL and severe: {finding.category} at {finding.location.path}. Continue the run?")


async def _verify_cve_nuclei(
    finding: Finding,
    target: LiveTarget,
    audit: LiveAudit,
    *,
    pause: Callable[[str], bool],
    live_cfg: LiveConfig,
    nuclei_settings: NucleiSettings | None,
) -> LiveVerdict:
    """Run Nuclei for a CVE finding; no AI agent involved. Same gates as the AI path: registered
    origin only, production asks first, audited, rate-limited (see sastrike.live.nuclei)."""
    result = None
    exc: Exception | None = None
    try:
        settings = nuclei_settings or load_nuclei_settings()
        result = await run_nuclei(finding.rule_id.upper(), target, live_cfg=live_cfg, settings=settings,
                                  audit=audit, fingerprint=finding.fingerprint, pause=pause)
    except NucleiRefused as e:
        verdict = _make_verdict("skipped", finding, f"Nuclei not run: {e}")
        _write_verdict(audit, finding, verdict)
        return verdict
    except Exception as e:  # NucleiError + any unexpected parse/config error
        exc = e
    verdict = nuclei_verdict(result, exc)
    _pause_if_real_and_severe(verdict, finding, pause)
    _write_verdict(audit, finding, verdict)
    return verdict


async def verify_finding(
    agent: LiveVerifyAgent,
    finding: Finding,
    target: LiveTarget,
    client: SafeLiveClient,
    audit: LiveAudit,
    *,
    pause: Callable[[str], bool],
    get_password: Callable[[str, str], str | None] = _default_get_password,
    redactor: Any | None = None,
    nuclei_settings: NucleiSettings | None = None,
) -> LiveVerdict:
    """Orchestrate one finding's live verification: plan -> classify -> send -> judge -> verdict."""
    _redactor = redactor or audit._redactor

    # CVE findings are handled by Nuclei — bypass the AI agent, NOT the live gates.
    if is_cve_finding(finding):
        live_cfg = client.cfg if client is not None else LiveConfig()
        return await _verify_cve_nuclei(finding, target, audit, pause=pause, live_cfg=live_cfg,
                                        nuclei_settings=nuclei_settings)

    agent.set_status("working", task=f"verify {finding.category} @ {finding.location.path}")

    try:
        # Fix 3: any unhandled error writes an unsure verdict instead of crashing.
        try:
            plan = await agent.plan(finding, target.url, target.account_labels)

            logged_in_labels: set[str] = set()
            sent_records: list[RequestRecord] = []

            for step in plan.steps:
                # Build the full URL
                req = PlannedRequest(
                    method=step.method,
                    url=urljoin(target.url, step.path),
                    state_changing=step.state_changing,
                    destructive=step.destructive,
                )

                decision, reason = client.classify(req)

                if decision is Decision.BLOCKED:
                    # Record a synthetic blocked record; continue to next step
                    rec = RequestRecord(
                        decision=Decision.BLOCKED,
                        reason=reason,
                        request={"method": req.method.upper(), "url": req.url, "headers": req.headers},
                    )
                    audit.write(finding.fingerprint, rec)
                    continue

                if decision is Decision.NEEDS_CONFIRM:
                    cont = pause(
                        f"{finding.category} test wants to send a state-changing request: "
                        f"{step.method} {step.path}. Continue?"
                    )
                    if not cont:
                        verdict = _make_verdict("skipped", finding, "user stopped before a state-changing step")
                        _write_verdict(audit, finding, verdict, _redactor)
                        return verdict
                    # User consented — fall through using confirmed=True

                # Fix 6: if step needs auth but target has no login recipe, block the step.
                if step.account_label and step.account_label not in logged_in_labels:
                    label = step.account_label
                    if target.login is None:
                        rec = RequestRecord(
                            decision=Decision.BLOCKED,
                            reason="no login recipe on target",
                            request={"method": req.method.upper(), "url": req.url, "headers": req.headers},
                        )
                        audit.write(finding.fingerprint, rec)
                        continue

                    password = get_password(target.name, label)
                    if password is None:
                        # No credentials — skip this step but continue
                        rec = RequestRecord(
                            decision=Decision.BLOCKED,
                            reason=f"no credentials for {label}",
                            request={"method": req.method.upper(), "url": req.url, "headers": req.headers},
                        )
                        audit.write(finding.fingerprint, rec)
                        continue

                    # Fix 1: clear cookies before each new account login to prevent session leakage.
                    client._client.cookies.clear()
                    username = _username_from_target(target, label)
                    try:
                        client.login(target.login, username, password)
                        logged_in_labels.add(label)
                    except LoginError as e:
                        rec = RequestRecord(
                            decision=Decision.BLOCKED,
                            reason=f"login failed for {label}: {e}",
                            request={"method": req.method.upper(), "url": req.url, "headers": req.headers},
                        )
                        audit.write(finding.fingerprint, rec)
                        continue

                # Send the request
                confirmed = (decision is Decision.NEEDS_CONFIRM)
                try:
                    # The sink writes the offending request to the audit log before site-hurt or a
                    # timeout is raised.
                    rec = client.send(req, confirmed=confirmed,
                                      audit_sink=lambda r: audit.write(finding.fingerprint, r))
                except SiteHurtError as e:
                    cont = pause(f"the site looks hurt; continue? ({e})")
                    if not cont:
                        verdict = _make_verdict("skipped", finding, "site appeared hurt; user stopped")
                        _write_verdict(audit, finding, verdict, _redactor)
                        return verdict
                    continue
                except httpx.TimeoutException:
                    cont = pause("request timed out; continue?")
                    if not cont:
                        verdict = _make_verdict("skipped", finding, "timeout: request timed out; user stopped")
                        _write_verdict(audit, finding, verdict, _redactor)
                        return verdict
                    continue
                except VolumeCapError:
                    break

                audit.write(finding.fingerprint, rec)
                if rec.decision is Decision.SENT:
                    sent_records.append(rec)

            # If nothing was actually sent, return unsure
            if not sent_records:
                verdict = _make_verdict("unsure", finding, "no safe step could be run")
                _write_verdict(audit, finding, verdict, _redactor)
                return verdict

            # Judge the results
            verdict = await agent.judge(finding, plan, sent_records)

            # If proven real and severe, pause to let caller decide whether to continue the run
            _pause_if_real_and_severe(verdict, finding, pause)

            _write_verdict(audit, finding, verdict, _redactor)
            return verdict

        except BudgetPaused:
            raise  # let it propagate to verify_run so it can handle partial verdicts
        except Exception as exc:
            # Fix 3: any error during planning/sending/judging becomes an unsure verdict.
            unsure = _make_verdict(
                "unsure", finding,
                f"error during verification: {type(exc).__name__}: {exc}",
            )
            _write_verdict(audit, finding, unsure, _redactor)
            return unsure

    finally:
        agent.done()
