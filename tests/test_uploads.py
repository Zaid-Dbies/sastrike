"""Uploaded zips are hostile: nothing may be written outside the new target folder, whatever the names
inside the archive say, and an oversized or malformed upload leaves nothing behind."""

from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path

import pytest

from sastrike.dashboard import uploads
from sastrike.dashboard.uploads import UploadError, unpack_zip, validate_folder


def _zip(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def _raw_zip(path: Path, infos: list[tuple[zipfile.ZipInfo, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for info, data in infos:
            zf.writestr(info, data)
    return path


def _targets(tmp_path: Path) -> Path:
    d = tmp_path / "targets"
    d.mkdir()
    return d


def test_limits_are_the_agreed_values() -> None:
    assert uploads.MAX_ZIP_BYTES == 1 * 1024**3
    assert uploads.MAX_UNPACKED_BYTES == 5 * 1024**3
    assert uploads.MAX_ENTRIES == 200_000


def test_plain_zip_unpacks_and_counts(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    z = _zip(tmp_path / "My App v2.zip", {"app/main.py": b"print(1)\n", "README.md": b"hi"})
    result = unpack_zip(z, targets, "My App v2.zip")
    assert result.files == 2 and result.bytes == len(b"print(1)\n") + 2
    assert result.target_path.parent == targets
    assert result.target_path.name.startswith("my-app-v2-") and len(result.target_path.name) == len("my-app-v2-") + 8
    assert (result.target_path / "app" / "main.py").read_bytes() == b"print(1)\n"
    assert stat.S_IMODE((result.target_path / "README.md").stat().st_mode) == 0o644


def test_single_top_folder_is_flattened(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    z = _zip(tmp_path / "repo.zip", {"repo-main/app.py": b"x", "repo-main/src/a.py": b"y"})
    result = unpack_zip(z, targets, "repo.zip")
    assert (result.target_path / "app.py").exists() and (result.target_path / "src" / "a.py").exists()
    assert not (result.target_path / "repo-main").exists()
    assert result.files == 2


def test_executable_bits_in_the_zip_are_not_kept(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    info = zipfile.ZipInfo("run.sh")
    info.external_attr = (stat.S_IFREG | 0o777) << 16
    z = _raw_zip(tmp_path / "x.zip", [(info, b"#!/bin/sh\n"), (zipfile.ZipInfo("keep.txt"), b"k")])
    result = unpack_zip(z, targets, "x.zip")
    assert stat.S_IMODE((result.target_path / "run.sh").stat().st_mode) == 0o644


@pytest.mark.parametrize(
    "name", ["../evil.txt", "a/../../evil.txt", "/abs.txt", "C:\\x.txt", "a\\..\\..\\evil.txt", "..\\evil.txt"]
)
def test_escaping_names_are_rejected_and_nothing_is_left(tmp_path: Path, name: str) -> None:
    targets = _targets(tmp_path)
    z = _raw_zip(tmp_path / "x.zip", [(zipfile.ZipInfo("fine.txt"), b"ok"), (zipfile.ZipInfo(name), b"evil")])
    with pytest.raises(UploadError):
        unpack_zip(z, targets, "x.zip")
    assert list(targets.iterdir()) == []
    assert not (tmp_path / "evil.txt").exists() and not (tmp_path.parent / "evil.txt").exists()


def test_symlink_entry_is_rejected(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    info = zipfile.ZipInfo("link")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    z = _raw_zip(tmp_path / "x.zip", [(info, b"/etc/passwd")])
    with pytest.raises(UploadError, match="link"):
        unpack_zip(z, targets, "x.zip")
    assert list(targets.iterdir()) == []


def test_case_colliding_names_are_rejected(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    z = _raw_zip(tmp_path / "x.zip", [(zipfile.ZipInfo("A.php"), b"1"), (zipfile.ZipInfo("a.php"), b"2")])
    with pytest.raises(UploadError):
        unpack_zip(z, targets, "x.zip")
    assert list(targets.iterdir()) == []


def test_file_and_folder_with_the_same_name_are_rejected(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    z = _raw_zip(tmp_path / "x.zip", [(zipfile.ZipInfo("a"), b"1"), (zipfile.ZipInfo("a/b.txt"), b"2")])
    with pytest.raises(UploadError):
        unpack_zip(z, targets, "x.zip")
    assert list(targets.iterdir()) == []


def test_too_many_entries(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    z = _zip(tmp_path / "x.zip", {f"f{i}.txt": b"x" for i in range(4)})
    with pytest.raises(UploadError, match="too many"):
        unpack_zip(z, targets, "x.zip", max_entries=3)
    assert list(targets.iterdir()) == []


def test_unpacked_limit_is_enforced_while_writing(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    z = _zip(tmp_path / "x.zip", {"small.txt": b"ok", "bomb.bin": b"\0" * 1_000_000})
    assert z.stat().st_size < 5000  # compresses tiny: the limit must count what is written, not the upload
    with pytest.raises(UploadError, match="too large"):
        unpack_zip(z, targets, "x.zip", max_unpacked=1000)
    assert list(targets.iterdir()) == []


@pytest.mark.parametrize("content", [b"", b"this is not a zip", b"PK\x03\x04broken"])
def test_not_a_zip(tmp_path: Path, content: bytes) -> None:
    targets = _targets(tmp_path)
    bad = tmp_path / "x.zip"
    bad.write_bytes(content)
    with pytest.raises(UploadError):
        unpack_zip(bad, targets, "x.zip")
    assert list(targets.iterdir()) == []


def test_empty_zip_is_rejected(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    z = _zip(tmp_path / "x.zip", {})
    with pytest.raises(UploadError):
        unpack_zip(z, targets, "x.zip")
    assert list(targets.iterdir()) == []


def test_non_utf8_name_does_not_crash(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    info = zipfile.ZipInfo("caf\u00e9/\u0645\u0644\u0641.py")
    z = _raw_zip(tmp_path / "x.zip", [(info, b"x"), (zipfile.ZipInfo("ok.py"), b"y")])
    try:
        result = unpack_zip(z, targets, "x.zip")
    except UploadError:
        assert list(targets.iterdir()) == []
    else:
        assert result.files == 2 and result.target_path.is_relative_to(targets)


@pytest.mark.parametrize("display", ["../../x.zip", "/etc/passwd.zip", "..", "", "\x00.zip", "a/b\\c.zip"])
def test_slug_cannot_escape_targets_dir(tmp_path: Path, display: str) -> None:
    targets = _targets(tmp_path)
    z = _zip(tmp_path / "x.zip", {"a.py": b"x"})
    result = unpack_zip(z, targets, display)
    assert result.target_path.parent == targets
    assert set(result.target_path.name) <= set("abcdefghijklmnopqrstuvwxyz0123456789-")


def test_two_uploads_of_the_same_name_get_different_folders(tmp_path: Path) -> None:
    targets = _targets(tmp_path)
    z = _zip(tmp_path / "x.zip", {"a.py": b"x"})
    assert unpack_zip(z, targets, "x.zip").target_path != unpack_zip(z, targets, "x.zip").target_path


def test_validate_folder_accepts_inside_home_rejects_outside_and_forbidden(tmp_path: Path) -> None:
    home = tmp_path / "home"
    project = home / "code" / "app"
    project.mkdir(parents=True)
    runs = home / "sastrike" / "runs"
    (runs / "r1").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    assert validate_folder(str(project), home=home, forbidden=[runs]) == project.resolve()
    for bad in [str(outside), str(home), str(runs), str(runs / "r1"), str(home / "missing"), "", "/"]:
        with pytest.raises(UploadError):
            validate_folder(bad, home=home, forbidden=[runs])


def test_validate_folder_rejects_a_file_and_a_symlink_pointing_outside_home(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / "file.txt").write_text("x", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, home / "sneaky")
    with pytest.raises(UploadError):
        validate_folder(str(home / "file.txt"), home=home, forbidden=[])
    with pytest.raises(UploadError):
        validate_folder(str(home / "sneaky"), home=home, forbidden=[])
