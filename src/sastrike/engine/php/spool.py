"""Hands work to the PHP tool containers through a folder both sides can see.

With Docker Compose, Sastrike runs in one container and the PHP tools in another that is already
running (no network, read-only system). Sastrike does not start containers itself, so it never needs
the Docker socket. Instead it leaves a job file in a shared folder and waits for the result file:

    <root>/spool/alive            touched by the worker every second while it is running
    <root>/spool/versions.json    tool versions, written by the worker when it starts
    <root>/spool/jobs/<id>.json   a job waiting to run (written whole, then renamed into place)
    <root>/spool/jobs/<id>.result.json   its result
    <root>/spool/jobs/<id>.cancel        "stop this job"
    <root>/t/<id>/                the job's own files (a copy of the code, the output folder)

The worker (docker/php-tools/worker.php) runs one job at a time as a separate low-privilege user,
and kills every process and clears its scratch space after each one. `SASTRIKE_PHP_WORK` names the
folder shared with the tools container and `SASTRIKE_PHP_COMPOSER` the one shared with the container
that downloads packages; when the first is unset, the tools are started with `docker run` as before.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shutil
import time
import uuid
from pathlib import Path

from sastrike.logging import get_logger

log = get_logger(__name__)

ENV_TOOLS = "SASTRIKE_PHP_WORK"
ENV_COMPOSER = "SASTRIKE_PHP_COMPOSER"
HEARTBEAT_MAX_AGE_S: float = 15.0
LINK_NAMES = frozenset({"target", "out", "work"})
_PLAIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_POLL_S = 0.1
NOT_RUNNING = "the PHP tools container is not running (start Sastrike again with `docker compose up`)"


def _root(env_name: str) -> Path | None:
    value = os.environ.get(env_name, "").strip()
    return Path(value) if value else None


def worker_mode() -> bool:
    """True when the PHP tools run in their own long-lived container (Docker Compose)."""
    return _root(ENV_TOOLS) is not None


def tools_spool() -> Spool | None:
    root = _root(ENV_TOOLS)
    return Spool(root) if root is not None else None


def composer_spool() -> Spool | None:
    root = _root(ENV_COMPOSER)
    return Spool(root) if root is not None else None


class Spool:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.spool = self.root / "spool"
        self.jobs = self.spool / "jobs"
        self.work = self.root / "t"

    # ------------------------------------------------------------------------------ worker state

    def alive(self) -> tuple[bool, str]:
        """(running, reason). The worker touches the heartbeat file about once a second."""
        try:
            age = time.time() - (self.spool / "alive").stat().st_mtime
        except OSError:
            return False, NOT_RUNNING
        if age > HEARTBEAT_MAX_AGE_S:
            return False, NOT_RUNNING
        return True, "PHP tools container is running"

    def version(self, command: str) -> str | None:
        try:
            data = json.loads((self.spool / "versions.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        value = data.get(command) if isinstance(data, dict) else None
        return value if isinstance(value, str) and value else None

    # ------------------------------------------------------------------------------------- jobs

    def new_job(self) -> tuple[str, Path]:
        """A fresh job id and its (empty) folder under `<root>/t/`."""
        job_id = uuid.uuid4().hex[:16]
        job_dir = self.work / job_id
        job_dir.mkdir(parents=True, mode=0o700)
        return job_id, job_dir

    def remove_job(self, job_id: str) -> None:
        shutil.rmtree(self.work / job_id, ignore_errors=True)

    async def run(
        self,
        job_id: str,
        argv: list[str],
        *,
        links: dict[str, str],
        timeout_s: int,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        """Run `argv` in the worker and wait for it: (exit_code, stdout, stderr). `links` maps
        /target, /out or /work in the worker to a folder inside this job's folder. Never raises for a
        failed or timed-out job (exit_code -1, like the `docker run` path); cancelling the caller
        tells the worker to stop the job."""
        for name, sub in links.items():
            if name not in LINK_NAMES or not _PLAIN.match(sub):
                raise ValueError(f"bad job link {name!r} -> {sub!r}")
        if not _PLAIN.match(job_id):
            raise ValueError(f"bad job id {job_id!r}")

        self.jobs.mkdir(parents=True, exist_ok=True)
        job_path = self.jobs / f"{job_id}.json"
        result_path = self.jobs / f"{job_id}.result.json"
        payload = {
            "id": job_id, "argv": list(argv), "links": dict(links), "cwd": cwd,
            "env": dict(env or {}), "timeout_s": int(timeout_s),
        }
        tmp = self.jobs / f"{job_id}.tmp"
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, job_path)

        try:
            while not result_path.exists():
                alive, why = self.alive()
                if not alive:
                    self._withdraw(job_id)
                    return -1, "", why
                await asyncio.sleep(_POLL_S)
        except asyncio.CancelledError:
            # The worker kills the job and removes its files when it sees this.
            with contextlib.suppress(OSError):
                (self.jobs / f"{job_id}.cancel").write_text("", encoding="utf-8")
            with contextlib.suppress(OSError):
                job_path.unlink()
            raise

        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            result = {"exit_code": -1, "stdout": "", "stderr": f"unreadable result from the PHP tools container: {exc}"}
        with contextlib.suppress(OSError):
            result_path.unlink()
        if not isinstance(result, dict):
            return -1, "", "unreadable result from the PHP tools container"
        if result.get("timed_out"):
            return -1, "", f"timed out after {timeout_s}s running: {' '.join(argv)}"
        code = result.get("exit_code")
        return (
            code if isinstance(code, int) and not isinstance(code, bool) else -1,
            str(result.get("stdout") or ""),
            str(result.get("stderr") or ""),
        )

    def _withdraw(self, job_id: str) -> None:
        for suffix in (".json", ".run", ".result.json", ".tmp", ".cancel"):
            with contextlib.suppress(OSError):
                (self.jobs / f"{job_id}{suffix}").unlink()
