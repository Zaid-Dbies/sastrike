"""A Laravel project's composer.json often lists classmap folders ("database/seeds"). Only composer.json
and composer.lock are copied into the scratch folder where packages are installed, so those folders are
missing there and `composer install` failed while writing the autoloader, which silently switched off
Psalm and PHPStan for the whole scan."""

from __future__ import annotations

import json
from pathlib import Path

from sastrike.engine.php.docker import ensure_classmap_dirs


def _write(dir_: Path, autoload: dict, autoload_dev: dict | None = None) -> None:
    dir_.mkdir(parents=True, exist_ok=True)
    (dir_ / "composer.json").write_text(json.dumps({"autoload": autoload, "autoload-dev": autoload_dev or {}}), encoding="utf-8")


def test_missing_classmap_folders_are_created_empty(tmp_path: Path) -> None:
    work = tmp_path / "work"
    _write(work, {"psr-4": {"App\\": "app/"}, "classmap": ["database/seeds", "database/factories"]}, {"classmap": ["tests/TestCase.php", "tests/support"]})
    created = ensure_classmap_dirs(work)
    assert (work / "database" / "seeds").is_dir() and (work / "database" / "factories").is_dir()
    assert (work / "tests" / "support").is_dir()
    assert not (work / "tests" / "TestCase.php").exists()  # a file entry is not turned into a folder
    assert sorted(created) == ["database/factories", "database/seeds", "tests/support"]
    assert list((work / "database" / "seeds").iterdir()) == []


def test_entries_that_point_outside_the_folder_are_ignored(tmp_path: Path) -> None:
    work = tmp_path / "work"
    _write(work, {"classmap": ["../escape", "/abs/elsewhere", "a/../../escape2", "ok/dir", 7, None, ""]})
    created = ensure_classmap_dirs(work)
    assert created == ["ok/dir"]
    assert not (tmp_path / "escape").exists() and not (tmp_path / "escape2").exists()


def test_a_symlink_planted_in_the_folder_is_not_followed(tmp_path: Path) -> None:
    work = tmp_path / "work"
    outside = tmp_path / "outside"
    outside.mkdir()
    _write(work, {"classmap": ["link/inner"]})
    (work / "link").symlink_to(outside)
    ensure_classmap_dirs(work)
    assert list(outside.iterdir()) == []


def test_missing_or_broken_composer_json_does_nothing(tmp_path: Path) -> None:
    assert ensure_classmap_dirs(tmp_path) == []
    (tmp_path / "composer.json").write_text("{not json", encoding="utf-8")
    assert ensure_classmap_dirs(tmp_path) == []
    (tmp_path / "composer.json").write_text(json.dumps({"autoload": "nope"}), encoding="utf-8")
    assert ensure_classmap_dirs(tmp_path) == []
