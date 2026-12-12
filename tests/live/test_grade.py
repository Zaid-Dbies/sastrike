"""Tests for sastrike.live.grade — uses real Entry objects and fingerprint-keyed verdicts."""
from __future__ import annotations

import yaml

from sastrike.eval.score import Entry
from sastrike.live.grade import grade, load_answer_key


def _entry(id: str, file: str, lines: tuple, category: str = "sqli", is_vulnerable: bool = True,
           also_accept: list | None = None) -> Entry:
    return Entry(
        id=id,
        is_vulnerable=is_vulnerable,
        category=category,
        file=file,
        lines=lines,
        also_accept=also_accept or [],
    )


def _finding(fingerprint: str, path: str, start_line: int, category: str = "sqli") -> dict:
    return {
        "fingerprint": fingerprint,
        "location": {"path": path, "start_line": start_line, "end_line": start_line},
        "category": category,
    }


ENTRIES = [
    _entry("LAB-001", "app/Controller.php", (37, 39)),
    _entry("LAB-002", "app/Admin.php", (10, 12), also_accept=[("app/Route.php", (5, 7))]),
    _entry("LAB-003", "app/Safe.php", (20, 22), is_vulnerable=False),   # decoy
    _entry("LAB-004", "app/User.php", (50, 52)),
]

# Findings that match each entry by location+category
F001 = _finding("fp001", "app/Controller.php", 37)
F002 = _finding("fp002", "app/Admin.php", 11)
F002_ALT = _finding("fp002alt", "app/Route.php", 6)   # matches LAB-002 via also_accept
F003 = _finding("fp003", "app/Safe.php", 21)
F004 = _finding("fp004", "app/User.php", 51)


def test_grade_perfect():
    findings = [F001, F002, F003, F004]
    verdicts = {"fp001": "real", "fp002": "real", "fp003": "fake", "fp004": "real"}
    r = grade(ENTRIES, findings, verdicts)
    assert r.proven == 3
    assert r.missed == 0
    assert r.false_alarms == 0
    assert r.total_real == 3
    assert r.total_decoys == 1


def test_grade_missed_bug():
    findings = [F001, F002, F003, F004]
    verdicts = {"fp001": "real", "fp002": "fake", "fp003": "fake", "fp004": "real"}
    r = grade(ENTRIES, findings, verdicts)
    assert r.proven == 2
    assert r.missed == 1


def test_grade_false_alarm():
    findings = [F001, F002, F003, F004]
    verdicts = {"fp001": "real", "fp002": "real", "fp003": "real", "fp004": "real"}
    r = grade(ENTRIES, findings, verdicts)
    assert r.false_alarms == 1
    assert r.proven == 3


def test_grade_also_accept():
    """Hit via also_accept location."""
    findings = [F001, F002_ALT, F004]
    verdicts = {"fp001": "real", "fp002alt": "real", "fp004": "real"}
    r = grade(ENTRIES, findings, verdicts)
    assert r.proven == 3
    assert r.missed == 0


def test_grade_no_verdicts():
    r = grade(ENTRIES, [], {})
    assert r.proven == 0
    assert r.missed == 3
    assert r.false_alarms == 0
    assert r.skipped == 4


def test_grade_no_matching_findings():
    """Findings exist but don't location-match any entry → all skipped."""
    unrelated = [_finding("fp999", "totally/different.php", 1)]
    r = grade(ENTRIES, unrelated, {"fp999": "real"})
    assert r.proven == 0
    assert r.false_alarms == 0
    assert r.skipped == 4


def test_load_answer_key(tmp_path):
    data = {
        "entries": [
            {
                "id": "LAB-001",
                "is_vulnerable": True,
                "category": "sqli",
                "file": "app/Controller.php",
                "lines": [37, 39],
            },
            {
                "id": "LAB-002",
                "is_vulnerable": False,
                "category": "xss",
                "file": "app/Safe.php",
                "lines": [1, 5],
                "also_accept": [{"file": "app/Route.php", "lines": [10, 12]}],
            },
        ]
    }
    f = tmp_path / "GROUND-TRUTH.yaml"
    f.write_text(yaml.safe_dump(data))
    entries = load_answer_key(f)
    assert len(entries) == 2
    assert entries[0].id == "LAB-001"
    assert entries[1].also_accept == [("app/Route.php", (10, 12))]
