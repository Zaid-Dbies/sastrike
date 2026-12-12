"""An engine that ran and produced its output, but has something to mention (Psalm falling back to its
bundled tools on an old Laravel version), completed with a note. Reporting it as failed hid real results
and sent people looking for a problem that was not there."""

from __future__ import annotations

from sastrike.contracts.events import EventKind
from sastrike.engine.base import failed_run, finish_run, started_run
from sastrike.index.builder import engine_outcome


def test_output_plus_note_is_completed_with_the_note() -> None:
    run = finish_run(started_run("psalm", None, 10), exit_code=2, findings=1, output_path="engines/psalm/psalm.sarif", error="used the bundled tools")
    kind, payload = engine_outcome(run, findings=1)
    assert kind == EventKind.TASK_COMPLETED
    assert payload == {"findings": 1, "note": "used the bundled tools"}


def test_no_output_and_an_error_is_failed() -> None:
    kind, payload = engine_outcome(failed_run("psalm", None, 10, "docker not running"), findings=0)
    assert kind == EventKind.TASK_FAILED and payload == {"error": "docker not running"}


def test_clean_run_is_completed_without_a_note() -> None:
    run = finish_run(started_run("bandit", None, 3), exit_code=0, findings=4, output_path="engines/bandit/out.json")
    assert engine_outcome(run, findings=4) == (EventKind.TASK_COMPLETED, {"findings": 4})


def test_fallback_note_is_one_readable_sentence_not_a_composer_log() -> None:
    from sastrike.engine.php.docker import fallback_note

    lines = [
        "composer require (analysis tools) failed: ./composer.json has been updated",
        "Running composer update",
        "Your requirements could not be resolved to an installable set of packages.",
        "",
        "  Problem 1",
        "    - Root composer.json requires php ^7.1.3 but your php version (8.3.33) does not satisfy that requirement.",
    ] + ["  Problem 2", "    - lots more text"] * 40
    note = fallback_note("Psalm", chr(10).join(lines))
    assert note.startswith("Psalm ran with its bundled tools.")
    assert "requires php ^7.1.3" in note  # the first concrete reason is kept
    assert len(note) < 420 and chr(10) not in note and "lots more text" not in note


def test_fallback_note_without_a_recognisable_reason_still_reads_well() -> None:
    from sastrike.engine.php.docker import fallback_note

    assert fallback_note("PHPStan", "") == "PHPStan ran with its bundled tools. This project's own packages could not be installed next to the analysis tools."
