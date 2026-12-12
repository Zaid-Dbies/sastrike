"""Shared "private sqlite file" helpers for every KB-family store (kb/store.py's ProjectKB/GlobalKB,
research/store.py's ResearchStore, ...). All of these hold data the user never asked to make
world-readable (verdicts, notes, watched topics, suggestions), so every directory this module
CREATES is 0700 and every store file it creates is 0600 before sqlite ever touches it."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

DIR_MODE = 0o700
FILE_MODE = 0o600


def make_private_dirs(directory: Path) -> None:
    """mkdir -p, with every directory this call CREATES set to 0700. Pre-existing directories are left
    alone."""
    missing: list[Path] = []
    d = directory
    while not d.exists():
        missing.append(d)
        if d.parent == d:
            break
        d = d.parent
    for d in reversed(missing):
        d.mkdir(mode=DIR_MODE, exist_ok=True)
        os.chmod(d, DIR_MODE)  # mkdir's mode is filtered by the umask


def connect_private(path: Path, schema: str, *, timeout: float = 5.0) -> sqlite3.Connection:
    """Open (creating if needed) a private sqlite file at `path`, apply `schema`, and return the
    connection with `row_factory = sqlite3.Row`. `timeout` (seconds sqlite will retry a locked
    database before raising `sqlite3.OperationalError`) defaults to sqlite3's own default of 5.0 --
    unchanged behaviour for every existing caller -- but a read that must never stall a scan for long
    (e.g. `agents.prompt_loader`'s overlay read) can pass a shorter one."""
    path = Path(path)
    make_private_dirs(path.parent)
    if not path.exists():
        # Create the store file 0600 before sqlite opens it, so it is never world-readable.
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, FILE_MODE))
        os.chmod(path, FILE_MODE)
    conn = sqlite3.connect(path, timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.executescript(schema)
    return conn
