"""sastrike.safe_fs: confined path resolution, no-follow copying and /out validation for a hostile tree."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest

from sastrike.safe_fs import (
    UnsafePathError,
    confine,
    confined_copy,
    copy_tree_confined,
    read_out_dir,
    write_text_nofollow,
)

# ---------------------------------------------------------------- confine


def test_confine_returns_resolved_path_inside_root(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "b.txt").write_text("x")
    assert confine(tmp_path, "a/b.txt") == (tmp_path / "a" / "b.txt").resolve()


@pytest.mark.parametrize("rel", ["../x", "a/../../x", "a/../b", "/etc/passwd", "", "a\\..\\..\\x"])
def test_confine_rejects_dotdot_absolute_and_empty(tmp_path: Path, rel: str) -> None:
    (tmp_path / "a").mkdir()
    with pytest.raises(UnsafePathError):
        confine(tmp_path, rel)


def test_confine_rejects_symlink_to_outside(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "vendor-src").symlink_to("/etc")
    with pytest.raises(UnsafePathError):
        confine(root, "vendor-src")
    with pytest.raises(UnsafePathError):
        confine(root, "vendor-src/hosts")


def test_confine_rejects_deep_symlink_dotdot_trick(tmp_path: Path) -> None:
    """The symlink + `..` escape shape: `deep -> a/b/c/d` absorbs `..` segments so the SOURCE stays inside root while
    the literal string climbs out. Any `..` component is refused outright."""
    root = tmp_path / "root"
    (root / "a" / "b" / "c" / "d").mkdir(parents=True)
    (root / "deep").symlink_to("a/b/c/d")
    (root / "escaped").mkdir()
    with pytest.raises(UnsafePathError):
        confine(root, "deep/../../../../escaped")


# ---------------------------------------------------------------- confined_copy


def test_confined_copy_copies_regular_files(tmp_path: Path) -> None:
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "pkg" / "sub").mkdir(parents=True)
    (src / "pkg" / "a.php").write_text("<?php echo 1;")
    (src / "pkg" / "sub" / "b.php").write_text("<?php echo 2;")

    report = confined_copy(src, dst, ["pkg/a.php", "pkg/sub/b.php"], max_bytes=1_000_000)

    assert sorted(report.copied) == ["pkg/a.php", "pkg/sub/b.php"]
    assert report.skipped == []
    assert (dst / "pkg" / "a.php").read_text() == "<?php echo 1;"
    assert (dst / "pkg" / "sub" / "b.php").read_text() == "<?php echo 2;"
    assert report.bytes_copied == len("<?php echo 1;") + len("<?php echo 2;")


def test_confined_copy_skips_symlinks_never_dereferences(tmp_path: Path) -> None:
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    secret = tmp_path / "host-secret"
    secret.write_text("TOP SECRET")
    (src / "leak").symlink_to(secret)
    (src / "inside-link").symlink_to("real.txt")
    (src / "real.txt").write_text("ok")
    (src / "dirlink").symlink_to(tmp_path)

    report = confined_copy(src, dst, ["leak", "inside-link", "real.txt", "dirlink/host-secret"], max_bytes=10_000)

    assert report.copied == ["real.txt"]
    skipped = dict(report.skipped)
    assert set(skipped) == {"leak", "inside-link", "dirlink/host-secret"}
    assert not (dst / "leak").exists() and not (dst / "leak").is_symlink()
    assert not (dst / "inside-link").exists() and not (dst / "inside-link").is_symlink()
    assert not (dst / "dirlink").exists()


def test_confined_copy_rejects_dotdot_and_absolute(tmp_path: Path) -> None:
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    (tmp_path / "outside.txt").write_text("nope")

    report = confined_copy(src, dst, ["../outside.txt", str(tmp_path / "outside.txt")], max_bytes=10_000)

    assert report.copied == []
    assert len(report.skipped) == 2
    assert not dst.exists() or list(dst.rglob("*")) == []


def test_confined_copy_skips_fifo_without_hanging(tmp_path: Path) -> None:
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    os.mkfifo(src / "pipe")

    report = confined_copy(src, dst, ["pipe"], max_bytes=10_000)

    assert report.copied == []
    assert dict(report.skipped)["pipe"] == "not-regular-file"
    assert not (dst / "pipe").exists()


def test_confined_copy_caps_total_bytes(tmp_path: Path) -> None:
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    (src / "a").write_bytes(b"x" * 60)
    (src / "b").write_bytes(b"y" * 60)

    report = confined_copy(src, dst, ["a", "b"], max_bytes=100)

    assert report.copied == ["a"]
    assert dict(report.skipped)["b"] == "byte-cap"
    assert report.bytes_copied == 60
    assert not (dst / "b").exists()


def test_confined_copy_does_not_write_through_symlink_in_destination(tmp_path: Path) -> None:
    """A symlink planted in the (scratch) destination by a previous container run must not be
    written through."""
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "f.txt").write_text("payload")
    (src / "g.txt").write_text("payload2")
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("original")
    dst.mkdir()
    (dst / "pkg").symlink_to(outside)
    (dst / "g.txt").symlink_to(victim)

    report = confined_copy(src, dst, ["pkg/f.txt", "g.txt"], max_bytes=10_000)

    assert list(outside.iterdir()) == []
    assert victim.read_text() == "original"
    assert "pkg/f.txt" not in report.copied


# ---------------------------------------------------------------- read_out_dir / write_text_nofollow


def test_read_out_dir_returns_only_regular_files_and_logs_symlinks(tmp_path: Path, caplog) -> None:
    out = tmp_path / "out"
    (out / "sub").mkdir(parents=True)
    (out / "phpstan.json").write_text("{}")
    (out / "sub" / "x.json").write_text("{}")
    (out / "planted").symlink_to(tmp_path / "victim")
    os.mkfifo(out / "fifo")

    with caplog.at_level(logging.WARNING):
        files = read_out_dir(out)

    assert sorted(p.relative_to(out).as_posix() for p in files) == ["phpstan.json", "sub/x.json"]
    assert "planted" in caplog.text


def test_read_out_dir_missing_dir_is_empty(tmp_path: Path) -> None:
    assert read_out_dir(tmp_path / "nope") == []


def test_write_text_nofollow_replaces_planted_symlink(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    victim = tmp_path / "zshrc"
    victim.write_text("original")
    (out / "phpstan.json").symlink_to(victim)

    write_text_nofollow(out / "phpstan.json", "attacker stdout")

    assert victim.read_text() == "original"
    assert not (out / "phpstan.json").is_symlink()
    assert (out / "phpstan.json").read_text() == "attacker stdout"


def test_copy_tree_confined_keeps_empty_dirs_skips_symlinks_and_excludes(tmp_path: Path) -> None:
    """Laravel needs bootstrap/cache/ to exist even when empty; symlinked dirs are never recreated."""
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "bootstrap" / "cache").mkdir(parents=True)
    (src / "app").mkdir()
    (src / "app" / "a.php").write_text("<?php")
    (src / "vendor" / "x").mkdir(parents=True)
    (src / "vendor" / "x" / "v.php").write_text("<?php")
    (src / "public").mkdir()
    (src / "public" / "storage").symlink_to(tmp_path)
    (src / "leak").symlink_to(tmp_path / "secret")
    (tmp_path / "secret").write_text("HOST SECRET")

    report = copy_tree_confined(src, dst, exclude_dirs=frozenset({"vendor"}), max_bytes=10_000)

    assert (dst / "bootstrap" / "cache").is_dir()
    assert (dst / "app" / "a.php").read_text() == "<?php"
    assert not (dst / "vendor").exists()
    assert not (dst / "public" / "storage").exists() and not (dst / "public" / "storage").is_symlink()
    assert not (dst / "leak").exists() and not (dst / "leak").is_symlink()
    assert {"public/storage", "leak"} <= {rel for rel, _ in report.skipped}


def test_copy_tree_confined_subdir(tmp_path: Path) -> None:
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "packages" / "good" / "empty").mkdir(parents=True)
    (src / "packages" / "good" / "f.php").write_text("<?php")
    (src / "other.php").write_text("<?php")

    copy_tree_confined(src, dst, "packages/good", max_bytes=10_000)

    assert (dst / "packages" / "good" / "empty").is_dir()
    assert (dst / "packages" / "good" / "f.php").exists()
    assert not (dst / "other.php").exists()
