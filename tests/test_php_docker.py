"""Tests for engine/php/docker.py's PhpToolbox. `available()` itself works without Docker running
(it must report False cleanly); the rest need a live daemon + built image."""

from __future__ import annotations

import pytest

from sastrike.engine.php.docker import PhpToolbox


def test_available_reports_missing_image_or_daemon_cleanly():
    tb = PhpToolbox("sastrike/this-image-should-not-exist:vX")
    ok, msg = tb.available()
    # Either docker itself is missing, or the (bogus) image is missing — never raises either way.
    assert isinstance(ok, bool)
    assert isinstance(msg, str) and msg


def test_available_never_raises_when_docker_binary_missing(monkeypatch):
    import subprocess

    def fake_run(*a, **kw):
        raise FileNotFoundError("no docker")

    monkeypatch.setattr(subprocess, "run", fake_run)
    tb = PhpToolbox("whatever:latest")
    ok, msg = tb.available()
    assert ok is False
    assert "docker" in msg.lower()


@pytest.mark.docker
def test_available_true_for_built_image():
    tb = PhpToolbox("sastrike/php-tools:8.3")
    ok, msg = tb.available()
    assert ok is True
    assert "sastrike/php-tools:8.3" in msg


@pytest.mark.docker
async def test_run_mounts_and_returns_output(tmp_path):
    tb = PhpToolbox("sastrike/php-tools:8.3")
    out_dir = tmp_path / "out"
    cache_dir = tmp_path / "cache"
    exit_code, stdout, _stderr = await tb.run(
        ["php", "-r", "echo 'hello-from-container';"],
        target_root=tmp_path,
        out_dir=out_dir,
        cache_dir=cache_dir,
        timeout_s=30,
    )
    assert exit_code == 0
    assert "hello-from-container" in stdout


@pytest.mark.docker
async def test_run_times_out_cleanly(tmp_path):
    tb = PhpToolbox("sastrike/php-tools:8.3")
    exit_code, _stdout, stderr = await tb.run(
        ["php", "-r", "sleep(30);"],
        target_root=tmp_path,
        out_dir=tmp_path / "out",
        cache_dir=tmp_path / "cache",
        timeout_s=1,
    )
    assert exit_code == -1
    assert "timed out" in stderr


@pytest.mark.docker
def test_composer_install_gated_by_ask():
    tb = PhpToolbox("sastrike/php-tools:8.3", {"allow_composer_install": "ask"})
    import asyncio

    rc, _out, err = asyncio.run(tb.composer_install(target_root=".", cache_dir="/tmp"))
    assert rc == -1
    assert "approval" in err


@pytest.mark.docker
def test_composer_install_never_disabled():
    tb = PhpToolbox("sastrike/php-tools:8.3", {"allow_composer_install": "never"})
    import asyncio

    rc, _out, err = asyncio.run(tb.composer_install(target_root=".", cache_dir="/tmp"))
    assert rc == -1
    assert "never" in err
