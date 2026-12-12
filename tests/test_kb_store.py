from datetime import UTC, datetime, timedelta
from pathlib import Path

from sastrike.kb.codehash import code_hash
from sastrike.kb.store import GlobalKB, Lesson, ProjectKB, Verdict, project_kb_path


def _v(fp="fp1", decision="not_a_bug", note="", when=None, h="h1"):
    return Verdict(fingerprint=fp, rule_id="r", category="xss", engine="opengrep", path="a.php", start_line=3,
                   symbol=None, stack="php-laravel", decision=decision, note=note, code_hash=h, run_id="run1",
                   decided_at=when or datetime.now(UTC))


def test_project_path_is_stable_and_named(tmp_path: Path) -> None:
    p1 = project_kb_path(tmp_path, "lab", Path("/x/lab"))
    assert p1 == project_kb_path(tmp_path, "lab", Path("/x/lab"))
    assert p1.parent == tmp_path / "projects" and p1.name.startswith("lab-") and p1.suffix == ".sqlite"
    assert p1 != project_kb_path(tmp_path, "lab", Path("/y/lab"))


def test_latest_wins_and_history_kept(tmp_path: Path) -> None:
    kb = ProjectKB.open(tmp_path / "p.sqlite")
    t = datetime.now(UTC)
    kb.record(_v(decision="not_a_bug", when=t))
    kb.record(_v(decision="real", when=t + timedelta(seconds=1)))
    assert kb.latest("fp1").decision == "real"
    assert [v.decision for v in kb.latest_all()] == ["real"]
    assert kb.latest("nope") is None
    kb.close()


def test_forget_and_note(tmp_path: Path) -> None:
    kb = ProjectKB.open(tmp_path / "p.sqlite")
    kb.record(_v())
    assert kb.set_note("fp1", "safe: cleanInput escapes") is True
    assert kb.latest("fp1").note == "safe: cleanInput escapes"
    assert kb.forget("fp1") >= 1 and kb.latest("fp1") is None
    assert kb.set_note("fp1", "x") is False
    kb.close()


def test_reopen_persists(tmp_path: Path) -> None:
    ProjectKB.open(tmp_path / "p.sqlite").record(_v())
    assert ProjectKB.open(tmp_path / "p.sqlite").latest("fp1") is not None


def test_global_share_active_and_dedupe(tmp_path: Path) -> None:
    g = GlobalKB.open(tmp_path / "global.sqlite")
    lid = g.share(Lesson(id=None, source_project="lab-1", fingerprint="fp1", category="xss", stack="php-laravel",
                         rule_id="r", note="n", decision="not_a_bug", shared_at=datetime.now(UTC)))
    assert lid > 0 and g.is_shared("lab-1", "fp1")
    assert [l.fingerprint for l in g.active("php-laravel")] == ["fp1"]
    assert g.active("js-node") == []
    g.close()


def test_global_set_status(tmp_path: Path) -> None:
    g = GlobalKB.open(tmp_path / "global.sqlite")
    lid = g.share(Lesson(id=None, source_project="research", fingerprint="fp1", category="xss",
                         stack="php-laravel", rule_id="r", note="n", decision="not_a_bug",
                         shared_at=datetime.now(UTC)))
    assert g.set_status(lid, "undone") is True
    assert lid not in [l.id for l in g.active()]
    assert g.set_status(999999, "undone") is False
    g.close()


def test_global_set_status_rejects_invalid_status(tmp_path: Path) -> None:
    import pytest

    g = GlobalKB.open(tmp_path / "global.sqlite")
    lid = g.share(Lesson(id=None, source_project="research", fingerprint="fp1", category="xss",
                         stack="php-laravel", rule_id="r", note="n", decision="not_a_bug",
                         shared_at=datetime.now(UTC)))
    with pytest.raises(ValueError):
        g.set_status(lid, "bogus")
    assert lid in [l.id for l in g.active()]  # rejected before any mutation
    g.close()


def test_code_hash_changes_with_code_and_handles_missing(tmp_path: Path) -> None:
    f = tmp_path / "a.php"
    f.write_text("\n".join(f"line {i}" for i in range(1, 21)))
    h1 = code_hash(tmp_path, "a.php", 10, 10)
    assert h1 == code_hash(tmp_path, "a.php", 10, 10)
    assert code_hash(tmp_path, "a.php", 10, 10) == code_hash(tmp_path, "a.php", 10, None)
    f.write_text(f.read_text().replace("line 18", "line eighteen"))  # outside the ±3 window (7..13)
    assert code_hash(tmp_path, "a.php", 10, 10) == h1
    f.write_text(f.read_text().replace("line 11", "line eleven"))
    assert code_hash(tmp_path, "a.php", 10, 10) != h1
    assert code_hash(tmp_path, "missing.php", 1, 1) is None
    assert code_hash(tmp_path, "a.php", 999, 999) is None


def test_config_kb_defaults() -> None:
    from sastrike.config import load_config
    cfg, _, _ = load_config()
    assert cfg.kb.hints_max_tokens == 800
    assert cfg.kb.no_share_suggest == []  # nothing is private by default; the user lists their own
    assert cfg.kb_path().name == "kb"


def test_tests_never_touch_the_real_repo_kb_dir() -> None:
    """conftest.py's autouse fixture: a relative kb_dir never resolves to <repo>/kb inside tests."""
    from sastrike.config import REPO_ROOT, load_config

    cfg, _, _ = load_config()
    assert cfg.kb_path() != REPO_ROOT / "kb"
    assert not str(cfg.kb_path()).startswith(str(REPO_ROOT / "kb"))


def test_kb_dirs_and_files_are_private(tmp_path: Path) -> None:
    import stat

    kb_root = tmp_path / "kb"
    ProjectKB.open(project_kb_path(kb_root, "lab", Path("/x/lab"))).close()
    GlobalKB.open(kb_root / "global.sqlite").close()

    for d in (kb_root, kb_root / "projects"):
        assert stat.S_IMODE(d.stat().st_mode) == 0o700, d
    for f in (project_kb_path(kb_root, "lab", Path("/x/lab")), kb_root / "global.sqlite"):
        assert stat.S_IMODE(f.stat().st_mode) == 0o600, f
