"""Tests for `sastrike.eval.importers` — round-trips of each pluggable finding importer against a small
fixture, against `tests/fixtures/eval/`."""

from __future__ import annotations

from pathlib import Path

from sastrike.eval.importers import IMPORTERS, import_sastrike, import_sarif

FIXTURES = Path(__file__).parent / "fixtures" / "eval"


# --------------------------------------------------------------------------------------------- registry


def test_importers_registry_has_the_three_required_keys() -> None:
    assert set(IMPORTERS) == {"sastrike", "sarif"}
    assert IMPORTERS["sastrike"] is import_sastrike
    assert IMPORTERS["sarif"] is import_sarif


# --------------------------------------------------------------------------------------------- sastrike


def test_import_sastrike_from_run_dir_last_record_wins_and_keeps_only_user_visible() -> None:
    out = import_sastrike(FIXTURES / "sastrike_run")
    by_id = {f["id"]: f for f in out}
    # Eval scores what the user sees -- latest status validated / approved /
    # confirmed-dynamic. Excluded: b2 dropped, c3 unverified, d4 rejected, g7 false-positive-dynamic,
    # h8 candidate (a1 is kept because its LATEST line is approved, not its first "candidate" one).
    assert set(by_id) == {"a1", "e5", "f6"}
    assert by_id["a1"]["status"] == "approved"  # the later of the two a1 lines, not "candidate"
    assert by_id["a1"]["title"] == "SQLi (approved)"
    assert by_id["e5"]["status"] == "validated"
    assert by_id["f6"]["status"] == "confirmed-dynamic"


def test_import_sastrike_accepts_a_direct_findings_jsonl_path() -> None:
    out_from_dir = import_sastrike(FIXTURES / "sastrike_run")
    out_from_file = import_sastrike(FIXTURES / "sastrike_run" / "findings.jsonl")
    assert {f["id"] for f in out_from_dir} == {f["id"] for f in out_from_file}


def test_import_sastrike_engine_filter() -> None:
    out = import_sastrike(FIXTURES / "sastrike_run", engine="secrets")
    assert [f["id"] for f in out] == ["e5"]  # c3 (secrets, unverified) is not user-visible


def test_import_sastrike_missing_run_dir_returns_empty() -> None:
    assert import_sastrike(FIXTURES / "no-such-run") == []














# --------------------------------------------------------------------------------------------- sarif


def test_import_sarif_parses_category_and_location() -> None:
    out = import_sarif(FIXTURES / "sample.sarif.json")
    assert len(out) == 1
    f = out[0]
    assert f["location"]["path"] == "src/app.py"
    assert f["location"]["start_line"] == 10
    assert f["cwe"] == "CWE-89"
    assert f["category"] == "sqli"
    # engine is taken from the SARIF's own tool.driver.name ("demo-scanner"), never the placeholder
    # Engine member used internally to satisfy Finding's validation.
    assert f["engine"] == "demo-scanner"


def test_import_sarif_explicit_engine_overrides_driver_name() -> None:
    out = import_sarif(FIXTURES / "sample.sarif.json", engine="psalm")
    assert out[0]["engine"] == "psalm"


def test_import_sarif_respects_explicit_target_root(tmp_path: Path) -> None:
    # target_root defaults to the sarif file's own parent dir; passing one explicitly must not error
    # even when it doesn't contain the referenced source file (falls back to the SARIF snippet text).
    out = import_sarif(FIXTURES / "sample.sarif.json", target_root=tmp_path)
    assert out[0]["snippet"]  # fallback snippet text from the SARIF result, not a crash
