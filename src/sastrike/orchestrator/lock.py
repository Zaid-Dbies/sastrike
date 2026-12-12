"""One process per run.

Whoever is executing a run (`sastrike scan`, `sastrike resume`, or the web UI) holds a small lock file in
the run folder. Without it, a run that is being driven in a terminal looks exactly like an interrupted
one, and resuming it from the UI would run the same scan twice and bill it twice.

The lock is advisory and tied to a process id: a lock whose process is gone is stale and is replaced.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

LOCK_NAME = "run.lock"


class RunLockedError(RuntimeError):
    def __init__(self, pid: int) -> None:
        super().__init__(f"this run is already running in another process (pid {pid})")
        self.pid = pid


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:  # exists, owned by someone else
        return True
    except (OverflowError, ValueError, OSError):
        return False
    return True


def holder(run_dir: Path) -> int | None:
    """Pid of the live process holding this run, or None (no lock, unreadable lock, or its process is gone)."""
    try:
        data = json.loads((Path(run_dir) / LOCK_NAME).read_text(encoding="utf-8"))
        pid = data["pid"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return None
    return pid if _alive(pid) else None


@contextlib.contextmanager
def _mutex(run_dir: Path) -> Iterator[None]:
    """Serialises "look at the lock, then take it" across processes. Held only for that moment."""
    fd = os.open(Path(run_dir) / (LOCK_NAME + ".mutex"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def acquire(run_dir: Path) -> None:
    """Take the lock for this process. Raises `RunLockedError` when another live process holds it.

    Two things keep this safe when several processes try at once: the check-then-take step runs under
    a short file lock, and the lock file is written whole and moved into place, so no one can ever read
    a half-written (empty) lock and mistake it for a stale one."""
    run_dir = Path(run_dir)
    path = run_dir / LOCK_NAME
    payload = json.dumps({"pid": os.getpid(), "started_at": datetime.now(UTC).isoformat()})
    with _mutex(run_dir):
        current = holder(run_dir)
        if current == os.getpid():
            return
        if current is not None:
            raise RunLockedError(current)
        fd, tmp_name = tempfile.mkstemp(prefix=LOCK_NAME + ".", suffix=".tmp", dir=run_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)  # replaces an absent or stale lock in one step
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise


def release(run_dir: Path) -> None:
    """Drop the lock if this process holds it. Never raises, never removes another process's lock."""
    with contextlib.suppress(OSError), _mutex(Path(run_dir)):
        if holder(run_dir) == os.getpid():
            (Path(run_dir) / LOCK_NAME).unlink()


@contextlib.contextmanager
def held(run_dir: Path) -> Iterator[None]:
    acquire(run_dir)
    try:
        yield
    finally:
        release(run_dir)
