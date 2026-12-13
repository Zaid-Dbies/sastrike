"""The PHP toolbox when the tools run in their own long-lived container (Docker Compose): no
`docker` command is ever started; the code and the output folder travel through the shared folder."""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path

import pytest
from php_worker_fake import FakeWorker, ok

from sastrike.engine.php.docker import PhpToolbox


@pytest.fixture
def roots(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    tools, composer = tmp_path / "php-work", tmp_path / "php-composer"
    monkeypatch.setenv("SASTRIKE_PHP_WORK", str(tools))
    monkeypatch.setenv("SASTRIKE_PHP_COMPOSER", str(composer))

    async def no_docker(*cmd: str, **kwargs: object) -> None:
        raise AssertionError(f"a process was started in worker mode: {cmd[:3]}")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", no_docker)
    return tools, composer


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "app").mkdir(parents=True)
    (target / "app" / "User.php").write_text("<?php class User {}", encoding="utf-8")
    (target / ".git").mkdir()
    (target / ".git" / "config").write_text("x", encoding="utf-8")
    return target


async def test_run_sends_a_copy_of_the_code_and_brings_the_output_back(roots, tmp_path: Path) -> None:
    tools, _ = roots
    target, out_dir, cache = _target(tmp_path), tmp_path / "out", tmp_path / "cache"
    out_dir.mkdir()
    (out_dir / "files.txt").write_text("app/User.php\n", encoding="utf-8")
    seen: dict = {}

    def handler(job: dict, job_dir: Path) -> dict:
        seen["code"] = (job_dir / "target" / "app" / "User.php").read_text(encoding="utf-8")
        seen["git"] = (job_dir / "target" / ".git").exists()
        seen["files"] = (job_dir / "out" / "files.txt").read_text(encoding="utf-8")
        (job_dir / "target" / "app" / "User.php").write_text("tampered", encoding="utf-8")
        (job_dir / "out" / "dump.jsonl").write_text('{"ok": 1}\n', encoding="utf-8")
        (job_dir / "out" / "files.txt").write_text("rewritten\n", encoding="utf-8")
        (job_dir / "out" / "nested").mkdir()
        (job_dir / "out" / "nested" / "a.txt").write_text("a", encoding="utf-8")
        os.symlink("/etc/passwd", job_dir / "out" / "evil")
        return ok(stdout="done")

    with FakeWorker(tools, handler) as worker:
        code, out, err = await PhpToolbox("img").run(
            ["php", "/opt/php-index/dump.php", "--root=/target"], target_root=target, out_dir=out_dir, cache_dir=cache,
        )
    assert (code, out, err) == (0, "done", "")
    (job,) = worker.seen
    assert job["argv"] == ["php", "/opt/php-index/dump.php", "--root=/target"]
    assert job["links"] == {"target": "target", "out": "out"}
    assert seen == {"code": "<?php class User {}", "git": False, "files": "app/User.php\n"}
    assert (out_dir / "dump.jsonl").read_text(encoding="utf-8") == '{"ok": 1}\n'
    assert (out_dir / "files.txt").read_text(encoding="utf-8") == "rewritten\n"
    assert (out_dir / "nested" / "a.txt").read_text(encoding="utf-8") == "a"
    assert not (out_dir / "evil").exists() and not (out_dir / "evil").is_symlink()
    assert (target / "app" / "User.php").read_text(encoding="utf-8") == "<?php class User {}"  # the real code is untouched
    assert list((tools / "t").iterdir()) == []  # the job's folder is removed


async def test_run_keeps_the_projects_own_vendor_folder(roots, tmp_path: Path) -> None:
    tools, _ = roots
    target = _target(tmp_path)
    (target / "vendor").mkdir()
    (target / "vendor" / "autoload.php").write_text("<?php", encoding="utf-8")
    seen: dict = {}

    def handler(job: dict, job_dir: Path) -> dict:
        seen["vendor"] = (job_dir / "target" / "vendor" / "autoload.php").is_file()
        return ok()

    with FakeWorker(tools, handler):
        await PhpToolbox("img").run(["psalm"], target_root=target, out_dir=tmp_path / "out", cache_dir=tmp_path / "cache")
    assert seen == {"vendor": True}


async def test_run_adds_the_downloaded_packages_when_the_project_has_none(roots, tmp_path: Path) -> None:
    tools, _ = roots
    target, cache = _target(tmp_path), tmp_path / "cache"
    (cache / "vendor").mkdir(parents=True)
    (cache / "vendor" / "autoload.php").write_text("<?php // cached", encoding="utf-8")
    seen: dict = {}

    def handler(job: dict, job_dir: Path) -> dict:
        seen["vendor"] = (job_dir / "target" / "vendor" / "autoload.php").read_text(encoding="utf-8")
        return ok()

    with FakeWorker(tools, handler):
        await PhpToolbox("img").run(["psalm"], target_root=target, out_dir=tmp_path / "out", cache_dir=cache)
    assert seen == {"vendor": "<?php // cached"}
    assert not (target / "vendor").exists()


async def test_run_on_our_own_prepared_copy_keeps_its_links(roots, tmp_path: Path) -> None:
    tools, _ = roots
    copy = tmp_path / "cache" / "target-copy"
    (copy / "vendor" / "pkg").mkdir(parents=True)
    (copy / "vendor" / "pkg" / "a.php").write_text("<?php", encoding="utf-8")
    os.symlink("pkg", copy / "vendor" / "alias")
    seen: dict = {}

    def handler(job: dict, job_dir: Path) -> dict:
        seen["link"] = os.readlink(job_dir / "target" / "vendor" / "alias")
        return ok()

    with FakeWorker(tools, handler):
        await PhpToolbox("img").run(
            ["phpstan"], target_root=copy, out_dir=tmp_path / "out", cache_dir=tmp_path / "cache", target_writable=True,
        )
    assert seen == {"link": "pkg"}


async def test_run_says_so_when_the_tools_container_is_down(roots, tmp_path: Path) -> None:
    code, _, err = await PhpToolbox("img").run(
        ["psalm"], target_root=_target(tmp_path), out_dir=tmp_path / "out", cache_dir=tmp_path / "cache",
    )
    assert code == -1 and "not running" in err


def test_available_and_versions_come_from_the_worker(roots, tmp_path: Path) -> None:
    tools, _ = roots
    box = PhpToolbox("img")
    ok_, why = box.available()
    assert ok_ is False and "not running" in why
    (tools / "spool").mkdir(parents=True)
    (tools / "spool" / "alive").write_text(str(time.time()), encoding="utf-8")
    (tools / "spool" / "versions.json").write_text(json.dumps({"psalm --version": "Psalm 6.18.0"}), encoding="utf-8")
    assert box.available()[0] is True
    assert box.tool_version("psalm", "--version") == "Psalm 6.18.0"
    assert box.tool_version("phpstan", "--version") is None


async def test_composer_install_runs_in_the_download_container_and_never_sees_the_code(roots, tmp_path: Path) -> None:
    _, composer = roots
    target, cache = _target(tmp_path), tmp_path / "cache"
    (target / "composer.json").write_text('{"require": {"monolog/monolog": "^3"}}', encoding="utf-8")
    seen: dict = {}

    def handler(job: dict, job_dir: Path) -> dict:
        seen["staged"] = sorted(p.name for p in (job_dir / "work").iterdir())
        seen["code"] = (job_dir / "work" / "app").exists()
        (job_dir / "work" / "vendor").mkdir(exist_ok=True)
        (job_dir / "work" / "vendor" / "autoload.php").write_text("<?php // installed", encoding="utf-8")
        return ok()

    with FakeWorker(composer, handler) as worker:
        code, _, err = await PhpToolbox("img", {"allow_composer_install": "always"}).composer_install(target, cache)
    assert code == 0, err
    (job,) = worker.seen
    assert job["argv"][:2] == ["composer", "install"]
    assert "--no-plugins" in job["argv"] and "--no-scripts" in job["argv"]
    assert job["links"] == {"work": "work"} and job["cwd"] == "/work"
    assert "composer.json" in seen["staged"] and seen["code"] is False
    assert (cache / "vendor" / "autoload.php").read_text(encoding="utf-8") == "<?php // installed"
    assert list((composer / "t").iterdir()) == []


async def test_analysis_packages_are_downloaded_in_two_steps_and_copied_back(roots, tmp_path: Path) -> None:
    _, composer = roots
    target, cache = _target(tmp_path), tmp_path / "cache"
    (target / "composer.json").write_text('{"require": {"laravel/framework": "^8"}}', encoding="utf-8")

    def handler(job: dict, job_dir: Path) -> dict:
        bin_dir = job_dir / "work" / "vendor" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        if job["argv"][1] == "require":
            assert (bin_dir.parent / "installed.txt").is_file()  # the first step's result came back in
            (bin_dir / "psalm").write_text("#!/bin/sh", encoding="utf-8")
        else:
            (bin_dir.parent / "installed.txt").write_text("1", encoding="utf-8")
        return ok()

    with FakeWorker(composer, handler) as worker:
        ok_, msg, analysis_dir = await PhpToolbox("img", {"allow_composer_install": "always"}).prepare_analysis_vendor(target, cache)
    assert ok_ is True, msg
    assert [job["argv"][1] for job in worker.seen] == ["install", "require"]
    assert analysis_dir == cache / "vendor-analysis"
    assert (analysis_dir / "vendor" / "bin" / "psalm").is_file()


async def test_programs_in_the_downloaded_packages_stay_runnable(roots, tmp_path: Path) -> None:
    """vendor/bin/phpstan is a program: the copies in and out must keep its executable bit."""
    tools, _ = roots
    copy = tmp_path / "cache" / "target-copy"
    (copy / "vendor" / "bin").mkdir(parents=True)
    tool = copy / "vendor" / "bin" / "phpstan"
    tool.write_text("#!/bin/sh\n", encoding="utf-8")
    tool.chmod(0o755)
    seen: dict = {}

    def handler(job: dict, job_dir: Path) -> dict:
        seen["runnable"] = os.access(job_dir / "target" / "vendor" / "bin" / "phpstan", os.X_OK)
        return ok()

    with FakeWorker(tools, handler):
        await PhpToolbox("img").run(
            ["phpstan"], target_root=copy, out_dir=tmp_path / "out", cache_dir=tmp_path / "cache", target_writable=True,
        )
    assert seen == {"runnable": True}


async def test_run_waits_while_another_tool_is_rebuilding_the_prepared_copy(roots, tmp_path: Path) -> None:
    """Psalm and PHPStan run side by side and share cache/target-copy: one must not copy it for its
    job while the other is rebuilding it."""
    from sastrike.engine.php.docker import _vendor_prep_lock

    tools, _ = roots
    cache = tmp_path / "cache"
    copy = cache / "target-copy"
    copy.mkdir(parents=True)
    (copy / "a.php").write_text("<?php", encoding="utf-8")

    with FakeWorker(tools, lambda job, d: ok()) as worker:
        lock = _vendor_prep_lock(cache)
        await lock.acquire()
        task = asyncio.create_task(
            PhpToolbox("img").run(["psalm"], target_root=copy, out_dir=tmp_path / "out", cache_dir=cache, target_writable=True)
        )
        await asyncio.sleep(0.4)
        assert worker.seen == [] and list((tools / "t").glob("*/target/a.php")) == []  # still waiting
        lock.release()
        code, _, _ = await task
    assert code == 0 and len(worker.seen) == 1
