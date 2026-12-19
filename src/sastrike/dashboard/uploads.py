"""Turning an uploaded zip, or a folder path typed into the web UI, into a scan target.

An uploaded archive is hostile input. The names inside it are chosen by whoever made it, so each one
is checked before anything is written, files are streamed out by hand (never `ZipFile.extract`), sizes
are counted while writing rather than trusted from the archive's own headers, and a rejected upload
leaves nothing behind. Nothing from an upload is ever executed.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import stat
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

from sastrike.safe_fs import UnsafePathError, confine

MAX_ZIP_BYTES = 1 * 1024**3
MAX_UNPACKED_BYTES = 5 * 1024**3
MAX_ENTRIES = 200_000
_CHUNK = 1024 * 1024
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


_EOCD = b"PK\x05\x06"
_ZIP64_LOCATOR = b"PK\x06\x07"
_ZIP64_EOCD = b"PK\x06\x06"


def _end_record(zip_path: Path) -> tuple[int, int] | None:
    """(entry count, central-directory size in bytes) as the archive's end record declares them, read
    from the last few kilobytes of the file without loading the directory. None if there is no end record."""
    try:
        with open(zip_path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            tail_len = min(size, 65_535 + 22 + 20)
            fh.seek(size - tail_len)
            tail = fh.read(tail_len)
            at = tail.rfind(_EOCD)
            if at < 0 or at + 22 > len(tail):
                return None
            entries, cd_size = struct.unpack_from("<H", tail, at + 10)[0], struct.unpack_from("<I", tail, at + 12)[0]
            if entries == 0xFFFF or cd_size == 0xFFFFFFFF:
                loc = tail.rfind(_ZIP64_LOCATOR, 0, at)
                if loc < 0:
                    return None
                fh.seek(struct.unpack_from("<Q", tail, loc + 8)[0])
                record = fh.read(56)
                if len(record) < 56 or record[:4] != _ZIP64_EOCD:
                    return None
                entries, cd_size = struct.unpack_from("<QQ", record, 32)
            return entries, cd_size
    except (OSError, struct.error):
        return None


def declared_entries(zip_path: Path) -> int | None:
    record = _end_record(zip_path)
    return None if record is None else record[0]


class UploadError(ValueError):
    """The upload or path cannot be used; `str(exc)` is a sentence safe to show the user."""


@dataclass
class Unpacked:
    target_path: Path
    files: int
    bytes: int


def _slug(display_name: str) -> str:
    stem = display_name.replace("\\", "/").rsplit("/", 1)[-1]
    if stem.lower().endswith(".zip"):
        stem = stem[:-4]
    slug = re.sub(r"[^a-z0-9]+", "-", stem.lower()).strip("-")[:40].strip("-")
    return slug or "upload"


def _entry_parts(name: str) -> tuple[str, ...]:
    """Validated path components of one archive entry name."""
    if not name or "\x00" in name:
        raise UploadError("The zip has an entry with an empty or invalid name.")
    normalised = name.replace("\\", "/")
    if normalised.startswith("/") or _DRIVE_RE.match(normalised):
        raise UploadError(f"The zip has an entry with an absolute path ({name!r}).")
    parts = tuple(p for p in normalised.split("/") if p not in ("", "."))
    if ".." in parts:
        raise UploadError(f"The zip has an entry that points outside its own folder ({name!r}).")
    return parts


def unpack_zip(
    zip_path: Path,
    targets_dir: Path,
    display_name: str,
    *,
    max_unpacked: int = MAX_UNPACKED_BYTES,
    max_entries: int = MAX_ENTRIES,
) -> Unpacked:
    """Unpack `zip_path` into a new, empty folder under `targets_dir` and return where it went.
    Raises `UploadError` (and removes the partly written folder) if anything about the archive is unsafe."""
    targets_dir = Path(targets_dir)
    targets_dir.mkdir(parents=True, exist_ok=True)
    dest = targets_dir / f"{_slug(display_name)}-{secrets.token_hex(4)}"
    dest.mkdir(exist_ok=False)
    try:
        files, total = _unpack_into(Path(zip_path), dest, max_unpacked=max_unpacked, max_entries=max_entries)
        if files == 0:
            raise UploadError("The zip has no files in it.")
        _flatten_single_folder(dest)
    except UploadError:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, OSError, EOFError) as exc:
        # BadZipFile: not a zip / corrupt. NotImplementedError: a compression method Python lacks.
        # RuntimeError: an encrypted entry. OSError/EOFError: truncated data, or a name the disk refuses.
        shutil.rmtree(dest, ignore_errors=True)
        raise UploadError("That file is not a zip this tool can read (it may be damaged or encrypted).") from exc
    return Unpacked(target_path=dest, files=files, bytes=total)


def _unpack_into(zip_path: Path, dest: Path, *, max_unpacked: int, max_entries: int) -> tuple[int, int]:
    files = 0
    total = 0
    # Opening a zip loads its whole directory into memory, so the declared size of that directory is
    # checked first, from the end record alone. A small file can otherwise declare millions of entries.
    record = _end_record(zip_path)
    if record is None:
        raise zipfile.BadZipFile("no end-of-central-directory record")
    declared, directory_bytes = record
    if declared > max_entries or directory_bytes > max_entries * 1024 + 1024 * 1024:
        raise UploadError(f"The zip has too many entries (more than {max_entries:,}).")
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:  # the end record can lie about the count; the real list cannot
            raise UploadError(f"The zip has too many entries (more than {max_entries:,}).")

        # First pass: validate every name before writing anything.
        planned: list[tuple[zipfile.ZipInfo, tuple[str, ...]]] = []
        seen_files: set[tuple[str, ...]] = set()
        seen_dirs: set[tuple[str, ...]] = set()
        for info in infos:
            # The Unix file type, when the archive records one (0 = not recorded, e.g. made on Windows).
            file_type = stat.S_IFMT(info.external_attr >> 16)
            if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise UploadError(f"The zip contains a link or special file ({info.filename!r}); only plain files are accepted.")
            if info.flag_bits & 0x1:
                raise UploadError("The zip is password protected; upload one that is not encrypted.")
            parts = _entry_parts(info.filename)
            if not parts:
                continue
            folded = tuple(p.casefold() for p in parts)
            is_dir = info.is_dir()
            for depth in range(1, len(folded)):
                seen_dirs.add(folded[:depth])
            if is_dir:
                seen_dirs.add(folded)
            else:
                if folded in seen_files:
                    raise UploadError(f"The zip has two files whose names differ only by case ({info.filename!r}).")
                seen_files.add(folded)
                planned.append((info, parts))
        clash = seen_files & seen_dirs
        if clash:
            raise UploadError(f"The zip uses the same name for a file and a folder ({'/'.join(min(clash))!r}).")

        # Second pass: write, counting real bytes.
        for info, parts in planned:
            try:
                out_path = confine(dest, "/".join(parts))
            except UnsafePathError as exc:
                raise UploadError(f"The zip has an unsafe path ({info.filename!r}).") from exc
            out_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            with zf.open(info) as src, open(out_path, "xb") as out:
                while True:
                    chunk = src.read(_CHUNK)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_unpacked:
                        raise UploadError(
                            f"The zip is too large once unpacked (more than {max_unpacked / 1024**3:.1f} GB)."
                        )
                    out.write(chunk)
            out_path.chmod(0o644)
            files += 1
    return files, total


def _flatten_single_folder(dest: Path) -> None:
    """`repo.zip` usually holds one top folder (`repo-main/...`). Scan its contents, not the wrapper."""
    children = list(dest.iterdir())
    if len(children) != 1 or not children[0].is_dir() or children[0].is_symlink():
        return
    wrapper = children[0]
    holding = dest / f".unwrap-{secrets.token_hex(4)}"
    wrapper.rename(holding)
    for child in holding.iterdir():
        child.rename(dest / child.name)
    holding.rmdir()


class FolderNotFoundError(UploadError):
    """The typed path does not exist where Sastrike runs."""


class FolderOutsideHomeError(UploadError):
    """The typed path exists but is not inside the home folder."""


# In Docker the container sees none of the computer's folders. docker-compose.yml shares one folder of
# projects with it, at `projects` in the container user's home, and names that folder's place on the
# user's own computer here, so a path can be typed the way the user knows it.
HOST_PROJECTS_ENV = "SASTRIKE_HOST_PROJECTS"
SHARED_FOLDER_NAME = "projects"


def _path_parts(path: str) -> tuple[bool, list[str]] | None:
    """(is a Windows path, its parts) for an absolute path with no `..` in it, else None. Only text
    is looked at: the path is one from another computer's point of view, so nothing is resolved."""
    text = path.strip()
    windows = bool(_DRIVE_RE.match(text))
    if windows:
        text = text.replace("\\", "/")
    elif not text.startswith("/"):
        return None
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if ".." in parts or "\x00" in text:
        return None
    return windows, parts


@dataclass(frozen=True)
class SharedFolder:
    """The one folder of projects a container is given. `inside` is where the container sees it,
    `host` is where it is on the user's computer, as docker-compose.yml was told."""

    inside: Path
    host: str

    @property
    def host_known(self) -> bool:
        """False when compose was given a relative folder ("./projects"): then nobody knows which
        folder on the computer that is, and paths can only be given as the container sees them."""
        return _path_parts(self.host) is not None

    def to_inside(self, typed: str) -> Path | None:
        """Where the container sees a path typed as the user knows it, or None when the path is not
        inside the shared folder (or is the shared folder itself)."""
        if not isinstance(typed, str):
            return None
        host, path = _path_parts(self.host), _path_parts(typed)
        if host is None or path is None or host[0] != path[0]:
            return None
        windows, root = host
        parts = path[1]
        same = (lambda a, b: a.casefold() == b.casefold()) if windows else (lambda a, b: a == b)
        if len(parts) <= len(root) or not all(same(a, b) for a, b in zip(root, parts, strict=False)):
            return None
        return self.inside.joinpath(*parts[len(root) :])

    def projects(self) -> list[dict[str, str]]:
        """The folders directly inside the shared folder: what can be scanned right now. Each comes
        with the path to type for it, as the user knows it when that is known."""
        try:
            names = sorted(
                (e.name for e in self.inside.iterdir() if not e.name.startswith(".") and e.is_dir() and not e.is_symlink()),
                key=str.casefold,
            )
        except OSError:
            return []
        if not self.host_known:
            return [{"name": name, "path": str(self.inside / name)} for name in names]
        separator = "\\" if _DRIVE_RE.match(self.host) else "/"
        return [{"name": name, "path": f"{self.host.rstrip('/' + chr(92))}{separator}{name}"} for name in names]

    def not_shared_message(self) -> str:
        where = f"inside {self.host}" if self.host_known else "in the `projects` folder next to docker-compose.yml"
        return (
            f"Sastrike runs in Docker and can read only the folders {where} on your computer. "
            "Move or copy the project into that folder, or upload it as a zip. To share a different "
            "folder, set SASTRIKE_PROJECTS to it and start Sastrike again."
        )


def shared_from_env(home: Path) -> SharedFolder | None:
    """The shared folder of projects when Sastrike runs from docker-compose.yml, else None."""
    host = os.environ.get(HOST_PROJECTS_ENV, "").strip()
    if not host:
        return None
    return SharedFolder(inside=Path(home) / SHARED_FOLDER_NAME, host=host.rstrip("/" + chr(92)) or host)


def validate_folder(path: str, *, home: Path, forbidden: list[Path]) -> Path:
    """A folder the user typed: it must exist, be a directory, and (after following symlinks) sit
    strictly inside `home` and outside every `forbidden` folder. Returns the resolved path."""
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise UploadError("Type the path of a folder on this computer.")
    try:
        resolved = Path(path.strip()).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise FolderNotFoundError("That folder does not exist.") from exc
    if not resolved.is_dir():
        raise UploadError("That path is a file, not a folder.")
    home_resolved = Path(home).resolve()
    if resolved == home_resolved or not resolved.is_relative_to(home_resolved):
        raise FolderOutsideHomeError("Choose a folder inside your home folder (not the home folder itself).")
    for bad in forbidden:
        bad_resolved = Path(bad).resolve()
        if resolved == bad_resolved or resolved.is_relative_to(bad_resolved):
            raise UploadError("That folder belongs to Sastrike itself and cannot be scanned.")
    return resolved
