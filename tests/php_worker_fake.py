"""A stand-in for the PHP worker container, for tests: it watches a spool folder the way
docker/php-tools/worker.php does and answers each job with whatever the test's handler returns."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Self


class FakeWorker:
    def __init__(self, root: Path, handler: Callable[[dict, Path], dict], *, beat: bool = True) -> None:
        self.root = Path(root)
        self.jobs = self.root / "spool" / "jobs"
        self.jobs.mkdir(parents=True, exist_ok=True)
        (self.root / "t").mkdir(exist_ok=True)
        self.handler = handler
        self.beat = beat
        self.seen: list[dict] = []
        self.cancelled: list[str] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def __enter__(self) -> Self:
        self._tick()
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def _tick(self) -> None:
        if self.beat:
            (self.root / "spool" / "alive").write_text(str(time.time()), encoding="utf-8")

    def _loop(self) -> None:
        while not self._stop.is_set():
            self._tick()
            for path in sorted(self.jobs.glob("*.json")):
                if path.name.endswith(".result.json"):
                    continue
                job = json.loads(path.read_text(encoding="utf-8"))
                path.rename(path.with_suffix(".run"))
                self.seen.append(job)
                result = self.handler(job, self.root / "t" / job["id"])
                if result.get("wait_for_cancel"):
                    cancel = self.jobs / f"{job['id']}.cancel"
                    while not cancel.exists() and not self._stop.is_set():
                        time.sleep(0.02)
                    self.cancelled.append(job["id"])
                    path.with_suffix(".run").unlink()
                    continue
                tmp = self.jobs / f"{job['id']}.result.tmp"
                tmp.write_text(json.dumps(result), encoding="utf-8")
                path.with_suffix(".run").unlink()
                tmp.rename(self.jobs / f"{job['id']}.result.json")
            time.sleep(0.02)


def ok(stdout: str = "", stderr: str = "", exit_code: int = 0) -> dict:
    return {"exit_code": exit_code, "stdout": stdout, "stderr": stderr, "timed_out": False}
