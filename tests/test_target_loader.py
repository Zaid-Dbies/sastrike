from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.target.loader import Target, TargetError, load_target

FIXTURE = Path(__file__).parent / "fixtures" / "sample-polyglot"


def test_load_target_valid_dir():
    target = load_target(FIXTURE)
    assert isinstance(target, Target)
    assert target.root == FIXTURE.resolve()
    assert target.name == "sample-polyglot"


def test_load_target_accepts_string_path():
    target = load_target(str(FIXTURE))
    assert target.root == FIXTURE.resolve()


def test_load_target_nonexistent_path_raises():
    with pytest.raises(TargetError):
        load_target(FIXTURE / "does-not-exist")


def test_load_target_file_not_dir_raises():
    with pytest.raises(TargetError):
        load_target(FIXTURE / "composer.json")


def test_load_target_resolves_relative_path(tmp_path, monkeypatch):
    sub = tmp_path / "proj"
    sub.mkdir()
    monkeypatch.chdir(tmp_path)
    target = load_target("proj")
    assert target.root == sub.resolve()
    assert target.name == "proj"
