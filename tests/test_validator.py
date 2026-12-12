"""Anti-hallucination validator: path safety, line-range checks, windowed snippet matching."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from fake_secrets import OPENAI_STYLE_KEY

from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.validation.validator import validate_all, validate_finding

RUN_ID = "run-test"


def _finding(*, path: str, start_line: int, snippet: str, end_line: int | None = None) -> Finding:
    fp, fp_loc = compute_fingerprints(
        category="sqli", cwe="CWE-89", path=path, symbol=None, snippet=snippet, start_line=start_line
    )
    return Finding(
        id="1",
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.AI_SAST,
        rule_id="r1",
        category="sqli",
        title="t",
        description="d",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path=path, start_line=start_line, end_line=end_line),
        snippet=snippet,
        run_id=RUN_ID,
        created_at=datetime.now(UTC),
    )


def _write(root: Path, rel: str, content: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def test_validated_exact_match(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", "line1\nline2\nquery('SELECT * FROM users WHERE id=' + uid)\nline4\n")
    f = _finding(path="app.py", start_line=3, snippet="query('SELECT * FROM users WHERE id=' + uid)")
    outcome = validate_finding(f, target_root=tmp_path, redacted_root=None)
    assert outcome.status == FindingStatus.VALIDATED


def test_validated_whitespace_only_difference(tmp_path: Path) -> None:
    # The real source wraps the call across two indented lines; the emitter reported it as one
    # logical line. normalize_snippet collapses any whitespace run (including "\n    ") to a single
    # space, so these must still match.
    _write(tmp_path, "app.py", "a\nb\nfoo(bar,\n    baz)\nc\n")
    f = _finding(path="app.py", start_line=3, snippet="foo(bar, baz)")
    outcome = validate_finding(f, target_root=tmp_path, redacted_root=None)
    assert outcome.status == FindingStatus.VALIDATED


def test_snippet_found_within_window_but_not_exact_line(tmp_path: Path) -> None:
    lines = [f"line{i}" for i in range(1, 11)]
    lines[4] = "needle_here()"  # line 5 (1-indexed)
    _write(tmp_path, "app.py", "\n".join(lines) + "\n")
    # Emitter claims line 7, but the real line is 5 -- within +-3 window (4..10).
    f = _finding(path="app.py", start_line=7, snippet="needle_here()")
    outcome = validate_finding(f, target_root=tmp_path, redacted_root=None)
    assert outcome.status == FindingStatus.VALIDATED


def test_unverified_wrong_snippet(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", "a\nb\nc\nd\ne\n")
    f = _finding(path="app.py", start_line=3, snippet="this text is nowhere in the file")
    outcome = validate_finding(f, target_root=tmp_path, redacted_root=None)
    assert outcome.status == FindingStatus.UNVERIFIED


def test_dropped_nonexistent_path(tmp_path: Path) -> None:
    f = _finding(path="does/not/exist.py", start_line=1, snippet="x")
    outcome = validate_finding(f, target_root=tmp_path, redacted_root=None)
    assert outcome.status == FindingStatus.DROPPED
    assert "does not exist" in outcome.note


def test_dropped_out_of_range_line(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", "a\nb\nc\n")
    f = _finding(path="app.py", start_line=99, snippet="x")
    outcome = validate_finding(f, target_root=tmp_path, redacted_root=None)
    assert outcome.status == FindingStatus.DROPPED
    assert "out of range" in outcome.note


def test_dropped_path_traversal_never_opens_outside_target(tmp_path: Path) -> None:
    # A file outside the target root that a hostile/hallucinated finding tries to reach.
    (tmp_path / "outside-secret.txt").write_text("TOP SECRET\n", encoding="utf-8")
    root = tmp_path / "target"
    root.mkdir()

    # Location's own pydantic validator rejects a leading "..", so we go through a subdir instead —
    # still a traversal attempt once resolved (target/sub/../../outside-secret.txt escapes target/),
    # and must never be opened.
    f = _finding(path="sub/../../outside-secret.txt", start_line=1, snippet="TOP SECRET")
    outcome = validate_finding(f, target_root=root, redacted_root=None)
    assert outcome.status == FindingStatus.DROPPED
    assert outcome.note == "path escapes target"


def test_validate_all_sets_status_and_note(tmp_path: Path) -> None:
    _write(tmp_path, "a.py", "x = 1\nsink(x)\n")
    findings = [
        _finding(path="a.py", start_line=2, snippet="sink(x)"),
        _finding(path="missing.py", start_line=1, snippet="x"),
    ]
    results = validate_all(findings, target_root=tmp_path, redacted_root=None)
    assert results[0].status == FindingStatus.VALIDATED
    assert results[1].status == FindingStatus.DROPPED
    assert results[0].validation_note is not None
    assert results[1].validation_note is not None


def test_validate_all_prefers_redacted_view_when_given(tmp_path: Path) -> None:
    target_root = tmp_path / "target"
    redacted_root = tmp_path / "redacted"
    _write(target_root, "app.py", f"secret = '{OPENAI_STYLE_KEY}'\n")
    _write(redacted_root, "app.py", "secret = <REDACTED:openai_key:ab12>\n")

    f = _finding(path="app.py", start_line=1, snippet="secret = <REDACTED:openai_key:ab12>")
    outcome = validate_finding(f, target_root=target_root, redacted_root=redacted_root)
    assert outcome.status == FindingStatus.VALIDATED
