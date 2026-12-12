"""What the Auditor is asked to re-check. Dependency advisories come from a public database and are
matched to exact package versions; there is no code for an AI to weigh, so sending them to the model
only costs money. On one real scan they were 84% of the audit bill."""

from __future__ import annotations

from sastrike.agents.auditor_runner import auditable
from sastrike.contracts.finding import Confidence, Engine, Finding, FindingStatus, Location, Severity


def _finding(uid: str, engine: Engine, path: str = "app/a.php") -> Finding:
    return Finding(
        id=uid, fingerprint=f"fp-{uid}", fingerprint_loc=f"fpl-{uid}", engine=engine, rule_id="r", category="sqli",
        title=uid, description="d", severity=Severity.HIGH, confidence=Confidence.HIGH,
        location=Location(path=path, start_line=1), snippet="x", status=FindingStatus.VALIDATED, run_id="run",
    )


def test_dependency_findings_are_not_sent_to_the_auditor() -> None:
    findings = [
        _finding("code", Engine.OPENGREP),
        _finding("ai", Engine.AI_SAST),
        _finding("dep1", Engine.SCA, "composer.lock"),
        _finding("dep2", Engine.SCA, "yarn.lock"),
        _finding("secret", Engine.SECRETS, "config/services.php"),
    ]
    assert [f.id for f in auditable(findings)] == ["code", "ai", "secret"]


def test_nothing_to_audit_when_only_dependencies_were_found() -> None:
    assert auditable([_finding("dep", Engine.SCA, "composer.lock")]) == []
