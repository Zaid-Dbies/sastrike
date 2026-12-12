"""Filesystem access to a possibly-hostile tree (a scanned target, or a directory a sandboxed tool
container could write into).

- `confine(root, rel)`: resolve a target-supplied relative path, refusing `..`, absolute paths and
  anything that resolves (through symlinks) outside `root`.
- `confined_copy(src_root, dst_root, rel_paths, max_bytes)`: copy only plain regular files, never
  following or recreating symlinks, skipping FIFOs/devices/sockets, capped on total bytes, and never
  writing through a symlink already sitting in the destination.
- `read_out_dir(out_dir)`: the regular files a container left in its output dir; symlinks and special
  files are refused and logged.
- `write_text_nofollow(path, text)`: host-side write into a container-shared dir that replaces, never
  follows, a planted symlink.
- `safe_read_bytes(path, root, max_bytes)`: the bounded, no-follow read `sastrike.safe_read` builds on.

Every "skip" is data (a reason string or a log line), never an exception, except `confine`, whose
caller decides what a refused path means."""

from __future__ import annotations

import os
import stat as stat_module
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath

from sastrike.logging import get_logger

log = get_logger(__name__)

# Total bytes one confined_copy may write, unless the caller passes its own cap. Generous enough for
# a real application tree without vendor/ and node_modules/, small enough that a crafted repo cannot
# fill the disk through the staging copy.
DEFAULT_MAX_COPY_BYTES = 1024 * 1024 * 1024

_READ_FLAGS = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
_WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
_CHUNK = 1024 * 1024


class UnsafePathError(ValueError):
    """A target-supplied path is absolute, has a `..` component, or resolves outside its root."""


@dataclass
class CopyReport:
    copied: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (rel path, reason)
    bytes_copied: int = 0


def _rel_parts(rel: str) -> tuple[str, ...]:
    """Validated components of `rel`. Both separators are treated as separators so `a\\..\\x` cannot
    slip a `..` past a POSIX-only split."""
    if not rel or "\x00" in rel:
        raise UnsafePathError(f"empty or NUL path: {rel!r}")
    if PurePosixPath(rel).is_absolute() or PureWindowsPath(rel).is_absolute() or rel.startswith(("/", "\\")):
        raise UnsafePathError(f"absolute path: {rel!r}")
    parts = tuple(p for p in rel.replace("\\", "/").split("/") if p not in ("", "."))
    if not parts:
        raise UnsafePathError(f"path names the root itself: {rel!r}")
    if ".." in parts:
        raise UnsafePathError(f"path has a '..' component: {rel!r}")
    return parts


def confine(root: Path, rel: str) -> Path:
    """The resolved path of `rel` under `root`. Raises `UnsafePathError` if `rel` is empty, absolute,
    has any `..` component, or resolves (through any symlink) outside `root`."""
    parts = _rel_parts(rel)
    root_resolved = Path(root).resolve()
    resolved = root_resolved.joinpath(*parts).resolve()
    if not resolved.is_relative_to(root_resolved):
        raise UnsafePathError(f"path resolves outside root: {rel!r}")
    return resolved


def _open_dest_dir(dst_root: Path, parts: tuple[str, ...]) -> Path | None:
    """Create/walk the parent directories of a destination one component at a time, refusing any
    component that already exists as a symlink or non-directory. None = refused."""
    current = dst_root
    for part in parts:
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            current.mkdir()
            continue
        if not stat_module.S_ISDIR(st.st_mode):  # a symlink (even to a dir) or a file
            return None
    return current


def _copy_fd_to_dest(src_fd: int, size: int, dest: Path) -> int:
    """Write at most `size` bytes from src_fd to `dest` (no-follow; a planted symlink is removed first)."""
    try:
        st = os.lstat(dest)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat_module.S_ISLNK(st.st_mode) or stat_module.S_ISREG(st.st_mode):
            dest.unlink()
        else:
            raise OSError(f"destination is not a regular file: {dest}")
    out_fd = os.open(dest, _WRITE_FLAGS | os.O_EXCL, 0o644)
    written = 0
    try:
        while written < size:
            chunk = os.read(src_fd, min(_CHUNK, size - written))
            if not chunk:
                break
            os.write(out_fd, chunk)
            written += len(chunk)
    finally:
        os.close(out_fd)
    return written


def confined_copy(
    src_root: Path, dst_root: Path, rel_paths: list[str], max_bytes: int = DEFAULT_MAX_COPY_BYTES
) -> CopyReport:
    """Copy each `rel_paths` entry from `src_root` to the same relative path under `dst_root`.

    Only files that are plain regular files at their literal location are copied: no symlink anywhere
    along the source path (a symlink is skipped and recorded, never dereferenced and never recreated),
    no `..`/absolute paths, no FIFOs/devices/sockets (opened non-blocking, checked with fstat). The
    running total never exceeds `max_bytes`; files that would cross it are skipped as "byte-cap".
    Destination directories are created as needed and never traversed through a symlink."""
    report = CopyReport()
    src_resolved = Path(src_root).resolve()
    dst_root = Path(dst_root)
    dst_root.mkdir(parents=True, exist_ok=True)

    for rel in rel_paths:
        try:
            parts = _rel_parts(rel)
            resolved = confine(src_resolved, rel)
        except UnsafePathError as exc:
            report.skipped.append((rel, "unsafe-path"))
            log.warning("safe_fs.copy_refused", path=rel, reason=str(exc))
            continue
        literal = src_resolved.joinpath(*parts)
        if resolved != literal or literal.is_symlink():
            report.skipped.append((rel, "symlink"))
            log.warning("safe_fs.copy_skipped_symlink", path=rel)
            continue

        try:
            src_fd = os.open(literal, _READ_FLAGS)
        except OSError:
            report.skipped.append((rel, "unreadable"))
            continue
        try:
            st = os.fstat(src_fd)
            if not stat_module.S_ISREG(st.st_mode):
                report.skipped.append((rel, "not-regular-file"))
                continue
            if report.bytes_copied + st.st_size > max_bytes:
                report.skipped.append((rel, "byte-cap"))
                log.warning("safe_fs.copy_byte_cap", path=rel, cap=max_bytes)
                continue
            dest_dir = _open_dest_dir(dst_root, parts[:-1])
            if dest_dir is None:
                report.skipped.append((rel, "unsafe-destination"))
                log.warning("safe_fs.copy_unsafe_destination", path=rel)
                continue
            try:
                written = _copy_fd_to_dest(src_fd, st.st_size, dest_dir / parts[-1])
            except OSError as exc:
                report.skipped.append((rel, "unsafe-destination"))
                log.warning("safe_fs.copy_write_failed", path=rel, error=str(exc))
                continue
        finally:
            os.close(src_fd)
        report.copied.append(rel)
        report.bytes_copied += written
    return report


def list_tree(root: Path, rel_dir: str = "", *, exclude_dirs: frozenset[str] = frozenset()) -> list[str]:
    """Relative paths (POSIX) of every non-directory entry under `root/rel_dir`, walked without
    following symlinks. Symlinks (to files or directories) are listed so `confined_copy` records them
    as skipped. `exclude_dirs` names directories (any depth) not to descend into."""
    base = Path(root) / rel_dir if rel_dir else Path(root)
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        d = Path(dirpath)
        keep = []
        for name in dirnames:
            if name in exclude_dirs:
                continue
            if (d / name).is_symlink():
                filenames.append(name)
            else:
                keep.append(name)
        dirnames[:] = sorted(keep)
        for name in sorted(filenames):
            out.append((d / name).relative_to(root).as_posix())
    return out


def copy_tree_confined(
    src_root: Path,
    dst_root: Path,
    rel_dir: str = "",
    *,
    exclude_dirs: frozenset[str] = frozenset(),
    max_bytes: int = DEFAULT_MAX_COPY_BYTES,
) -> CopyReport:
    """Copy the tree at `src_root/rel_dir` to the same place under `dst_root`: every real directory
    (empty ones too -- e.g. Laravel's bootstrap/cache/) is recreated, then files go through
    `confined_copy`. Symlinks (to files or directories) are skipped and recorded, never followed or
    recreated; `exclude_dirs` names directories (any depth) not copied at all."""
    src_resolved = Path(src_root).resolve()
    dst_root = Path(dst_root)
    dst_root.mkdir(parents=True, exist_ok=True)
    base = src_resolved / rel_dir if rel_dir else src_resolved
    if rel_dir:
        confine(src_resolved, rel_dir)  # raises UnsafePathError for '..'/absolute/escaping rel_dir
    report = CopyReport()
    for dirpath, dirnames, _filenames in os.walk(base, followlinks=False):
        d = Path(dirpath)
        dirnames[:] = sorted(n for n in dirnames if n not in exclude_dirs and not (d / n).is_symlink())
        rel = d.relative_to(src_resolved).as_posix()
        if rel != "." and _open_dest_dir(dst_root, _rel_parts(rel)) is None:
            report.skipped.append((rel, "unsafe-destination"))
            dirnames[:] = []
    files = confined_copy(src_resolved, dst_root, list_tree(src_resolved, rel_dir, exclude_dirs=exclude_dirs), max_bytes)
    files.skipped[:0] = report.skipped
    return files


def read_out_dir(out_dir: Path) -> list[Path]:
    """Every regular file under `out_dir` (recursing into real subdirectories) whose resolved path
    stays under `out_dir`. Symlinks, FIFOs, sockets and devices are refused and logged at warning."""
    out_dir = Path(out_dir)
    if not out_dir.is_dir() or out_dir.is_symlink():
        return []
    root_resolved = out_dir.resolve()
    found: list[Path] = []
    stack = [out_dir]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            path = Path(entry.path)
            if entry.is_symlink():
                log.warning("safe_fs.out_dir_symlink_refused", path=str(path))
                continue
            if entry.is_dir(follow_symlinks=False):
                stack.append(path)
                continue
            if not entry.is_file(follow_symlinks=False):
                log.warning("safe_fs.out_dir_special_file_refused", path=str(path))
                continue
            if not path.resolve().is_relative_to(root_resolved):
                log.warning("safe_fs.out_dir_path_outside_refused", path=str(path))
                continue
            found.append(path)
    return sorted(found)


def write_text_nofollow(path: Path, text: str, *, encoding: str = "utf-8") -> None:
    """Write `text` to `path`, first removing any symlink (or file) at that name, and opening with
    O_NOFOLLOW|O_EXCL so a symlink planted between the unlink and the open is not followed either."""
    path = Path(path)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat_module.S_ISDIR(st.st_mode):
            raise IsADirectoryError(str(path))
        if stat_module.S_ISLNK(st.st_mode):
            log.warning("safe_fs.planted_symlink_replaced", path=str(path))
        path.unlink()
    fd = os.open(path, _WRITE_FLAGS | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w", encoding=encoding) as fh:
        fh.write(text)


def safe_read_bytes(path: Path, root: Path, *, max_bytes: int) -> bytes | None:
    """Read `path` as bytes, or None if it is anything other than a plain regular file inside `root`
    of at most `max_bytes`. Handles: symlinks that escape `root`, FIFO/device/socket/directory entries
    (not `S_ISREG`), and oversized files. Opened once (non-blocking, no-follow on the final component)
    and every check runs on that descriptor, then at most `max_bytes + 1` bytes are read -- so a file
    swapped or grown between the check and the read is still refused."""
    try:
        root_resolved = Path(root).resolve()
        resolved = Path(path).resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(root_resolved):
        log.debug("safe_read.unsafe_path_outside_root", path=str(path))
        return None
    try:
        fd = os.open(resolved, _READ_FLAGS)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat_module.S_ISREG(st.st_mode):
            log.debug("safe_read.unsafe_path_not_regular_file", path=str(path))
            return None
        if st.st_size > max_bytes:
            log.debug("safe_read.oversized_file_skipped", path=str(path), size_bytes=st.st_size)
            return None
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, _CHUNK))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        log.debug("safe_read.oversized_file_skipped", path=str(path), size_bytes=len(data))
        return None
    return data
