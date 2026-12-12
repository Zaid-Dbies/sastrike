"""Shared "safe file read" helper for code that reads files from a possibly-hostile project tree
(a scanned target, not Sastrike's own repo).

`safe_read_text` refuses anything that resolves outside the expected root (a symlink escape), is not
a plain regular file (a FIFO/device/socket/directory someone dropped in the tree -- reading one of
those can hang or return garbage), or is larger than the caller's `max_bytes` cap (a crafted giant
file). Any of those cases is treated the same as "no data here": `None`, never raised.

Originally written for `sastrike.research.topics` (manifest/lock file reads for topic suggestions);
`sastrike.kb.export` reuses it for source snippet reads, with its own, smaller cap, so the
logic lives here once instead of being duplicated."""

from __future__ import annotations

from pathlib import Path

from sastrike.safe_fs import (  # noqa: F401 - re-exported: safe_fs is the one home for hostile-tree I/O
    CopyReport,
    UnsafePathError,
    confine,
    confined_copy,
    read_out_dir,
    safe_read_bytes,
    write_text_nofollow,
)


def safe_read_text(path: Path, root: Path, *, max_bytes: int) -> str | None:
    """Read `path` as text, or return None if it is anything other than a small, plain regular file
    inside `root` (see `sastrike.safe_fs.safe_read_bytes` for the exact checks)."""
    data = safe_read_bytes(path, root, max_bytes=max_bytes)
    return None if data is None else data.decode("utf-8", errors="ignore")
