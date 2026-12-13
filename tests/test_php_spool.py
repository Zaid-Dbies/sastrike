"""The shared-folder hand-off between Sastrike and the PHP tool containers (engine/php/spool.py).

With Docker Compose, Sastrike does not start the PHP tools itself (that would need the Docker socket).
The tool containers are already running; Sastrike leaves a job file in a folder both can see and
waits for the result file."""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

import pytest
from php_worker_fake import FakeWorker, ok

from sastrike.engine.php import spool as spool_mod
from sastrike.engine.php.spool import Spool


def test_worker_mode_is_off_unless_the_folder_is_named(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("SASTRIKE_PHP_WORK", raising=False)
    monkeypatch.delenv("SASTRIKE_PHP_COMPOSER", raising=False)
    assert spool_mod.worker_mode() is False
    assert spool_mod.tools_spool() is None and spool_mod.composer_spool() is None
    monkeypatch.setenv("SASTRIKE_PHP_WORK", str(tmp_path / "w"))
    monkeypatch.setenv("SASTRIKE_PHP_COMPOSER", str(tmp_path / "c"))
    assert spool_mod.worker_mode() is True
    assert spool_mod.tools_spool().root == tmp_path / "w"
    assert spool_mod.composer_spool().root == tmp_path / "c"


def test_alive_needs_a_recent_heartbeat(tmp_path: Path) -> None:
    sp = Spool(tmp_path)
    alive, why = sp.alive()
    assert alive is False and "not running" in why
    (tmp_path / "spool").mkdir()
    beat = tmp_path / "spool" / "alive"
    beat.write_text("x", encoding="utf-8")
    assert sp.alive()[0] is True
    old = time.time() - 120
    os.utime(beat, (old, old))
    alive, why = sp.alive()
    assert alive is False and "not running" in why


def test_a_job_carries_the_command_and_gets_its_result_back(tmp_path: Path) -> None:
    def handler(job: dict, job_dir: Path) -> dict:
        assert job_dir.is_dir()
        return ok(stdout="hello", stderr="warn", exit_code=3)

    async def go() -> tuple[int, str, str]:
        sp = Spool(tmp_path)
        job_id, job_dir = sp.new_job()
        (job_dir / "out").mkdir()
        return await sp.run(job_id, ["php", "-v"], links={"out": "out"}, cwd="/out", env={"A": "1"}, timeout_s=30)

    with FakeWorker(tmp_path, handler) as worker:
        assert asyncio.run(go()) == (3, "hello", "warn")
    (job,) = worker.seen
    assert job["argv"] == ["php", "-v"]
    assert job["links"] == {"out": "out"}
    assert job["cwd"] == "/out" and job["env"] == {"A": "1"} and job["timeout_s"] == 30
    assert list((tmp_path / "spool" / "jobs").iterdir()) == []  # nothing left behind


def test_a_job_the_worker_timed_out_reads_like_a_docker_timeout(tmp_path: Path) -> None:
    async def go() -> tuple[int, str, str]:
        sp = Spool(tmp_path)
        job_id, _ = sp.new_job()
        return await sp.run(job_id, ["psalm", "--x"], links={}, timeout_s=7)

    with FakeWorker(tmp_path, lambda job, d: {"exit_code": 137, "stdout": "", "stderr": "", "timed_out": True}):
        code, out, err = asyncio.run(go())
    assert code == -1 and out == ""
    assert "timed out after 7s" in err and "psalm --x" in err


def test_a_worker_that_stops_answering_fails_the_job_in_plain_words(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(spool_mod, "HEARTBEAT_MAX_AGE_S", 0.3)

    async def go() -> tuple[int, str, str]:
        sp = Spool(tmp_path)
        job_id, _ = sp.new_job()
        return await sp.run(job_id, ["php", "-v"], links={}, timeout_s=600)

    (tmp_path / "spool" / "jobs").mkdir(parents=True)
    started = time.monotonic()
    code, _, err = asyncio.run(go())
    assert code == -1 and "not running" in err
    assert time.monotonic() - started < 10
    assert list((tmp_path / "spool" / "jobs").iterdir()) == []  # the unanswered job is withdrawn


def test_cancelling_tells_the_worker_to_stop_the_job(tmp_path: Path) -> None:
    async def go(worker: FakeWorker) -> None:
        sp = Spool(tmp_path)
        job_id, _ = sp.new_job()
        task = asyncio.create_task(sp.run(job_id, ["phpstan"], links={}, timeout_s=600))
        while not worker.seen:
            await asyncio.sleep(0.02)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        for _ in range(100):
            if worker.cancelled:
                break
            await asyncio.sleep(0.02)

    with FakeWorker(tmp_path, lambda job, d: {"wait_for_cancel": True}) as worker:
        asyncio.run(go(worker))
    assert worker.cancelled == [worker.seen[0]["id"]]


def test_job_ids_and_link_names_are_plain(tmp_path: Path) -> None:
    sp = Spool(tmp_path)
    job_id, job_dir = sp.new_job()
    assert job_id.isalnum() and job_dir == tmp_path / "t" / job_id

    async def bad() -> None:
        await sp.run(job_id, ["php"], links={"target": "../x"}, timeout_s=5)

    with pytest.raises(ValueError):
        asyncio.run(bad())


def test_versions_come_from_the_file_the_worker_wrote(tmp_path: Path) -> None:
    sp = Spool(tmp_path)
    assert sp.version("psalm --version") is None
    (tmp_path / "spool").mkdir()
    (tmp_path / "spool" / "versions.json").write_text('{"psalm --version": "Psalm 6.18.0"}', encoding="utf-8")
    assert sp.version("psalm --version") == "Psalm 6.18.0"
    assert sp.version("other") is None
