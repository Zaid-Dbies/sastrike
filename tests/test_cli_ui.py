"""`sastrike ui`: the one command that starts the web UI."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

import sastrike.cli as cli_mod
from sastrike.config import load_config
from sastrike.dashboard import account as acct
from sastrike.dashboard.server import DashboardServer, RunRegistry

runner = CliRunner()


def _patched_config(monkeypatch, tmp_path: Path, *, host: str = "127.0.0.1", port: int = 8765):
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.dashboard.host = host
    cfg.dashboard.port = port
    monkeypatch.setattr(cli_mod, "load_config", lambda: (cfg, models_cfg, settings))
    return cfg


def test_ui_and_dashboard_help_exist() -> None:
    for command in (["ui", "--help"], ["dashboard", "--help"], ["ui", "reset-account", "--help"]):
        result = runner.invoke(cli_mod.app, command)
        assert result.exit_code == 0, result.output
    assert "--port" in runner.invoke(cli_mod.app, ["ui", "--help"]).output
    assert "--no-open" in runner.invoke(cli_mod.app, ["ui", "--help"]).output


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "example.com", ""])
def test_ui_refuses_non_loopback_host(monkeypatch, tmp_path: Path, host: str) -> None:
    _patched_config(monkeypatch, tmp_path, host=host)
    result = runner.invoke(cli_mod.app, ["ui", "--no-open"])
    assert result.exit_code == 1
    assert "only runs on this machine" in result.output


def test_ui_reports_port_in_use_without_traceback(monkeypatch, tmp_path: Path) -> None:
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        _patched_config(monkeypatch, tmp_path, port=port)
        result = runner.invoke(cli_mod.app, ["ui", "--no-open"])
    assert result.exit_code == 1
    assert f"port {port} is already in use" in result.output and "--port" in result.output
    assert "Traceback" not in result.output


def test_ui_port_option_overrides_config(monkeypatch, tmp_path: Path) -> None:
    cfg = _patched_config(monkeypatch, tmp_path)
    seen = {}

    async def fake_serve(cfg_arg, *, control: bool, open_browser: bool) -> None:
        seen.update(port=cfg_arg.dashboard.port, control=control, open_browser=open_browser)

    monkeypatch.setattr(cli_mod, "_serve_dashboard", fake_serve)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
    result = runner.invoke(cli_mod.app, ["ui", "--port", str(free), "--no-open"])
    assert result.exit_code == 0, result.output
    assert seen == {"port": free, "control": True, "open_browser": False} and cfg.dashboard.port == free


def test_reset_account_deletes_the_file_after_confirmation(monkeypatch, tmp_path: Path) -> None:
    path = tmp_path / "account.json"
    monkeypatch.setenv("SASTRIKE_ACCOUNT_FILE", str(path))
    acct.register("tester", "correct horse battery", path)
    declined = runner.invoke(cli_mod.app, ["ui", "reset-account"], input="n\n")
    assert declined.exit_code == 1 and path.exists()
    accepted = runner.invoke(cli_mod.app, ["ui", "reset-account"], input="y\n")
    assert accepted.exit_code == 0 and not path.exists()
    nothing = runner.invoke(cli_mod.app, ["ui", "reset-account", "--yes"])
    assert nothing.exit_code == 0 and "no account" in nothing.output.lower()


async def test_server_start_control_true_serves_setup_and_shuts_its_manager_down(tmp_path: Path) -> None:
    cfg, _, _ = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        cfg.dashboard.port = probe.getsockname()[1]
    server = await DashboardServer.start(cfg, RunRegistry(tmp_path / "runs"), control=True)
    try:
        app = server.server.config.app
        assert app.state.control is True and app.state.manager is not None
        client = TestClient(app, base_url="http://127.0.0.1")
        assert client.get("/api/session").json()["control"] is True
    finally:
        await server.stop()
    assert server.manager is not None and server.manager.active_run_id is None


async def test_server_start_default_is_watch_only(tmp_path: Path) -> None:
    cfg, _, _ = load_config()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        cfg.dashboard.port = probe.getsockname()[1]
    server = await DashboardServer.start(cfg, RunRegistry(tmp_path / "runs"))
    try:
        assert server.server.config.app.state.control is False and server.manager is None
    finally:
        await server.stop()


def test_ui_stops_cleanly_when_the_process_is_asked_to_terminate(tmp_path: Path) -> None:
    """Stopping the server from outside (closing the terminal, `kill`, a service manager) must go through
    the normal shutdown, which pauses a running scan. Before, the process was simply killed and the scan
    stayed marked as running."""
    import os
    import signal
    import subprocess
    import sys
    import time
    import urllib.request

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {**os.environ, "SASTRIKE_ACCOUNT_FILE": str(tmp_path / "account.json"), "OPENAI_API_KEY": ""}
    proc = subprocess.Popen(
        [sys.executable, "-m", "sastrike.cli", "ui", "--no-open", "--port", str(port)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
    )
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/account", timeout=1).read()
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise AssertionError("the server never came up")
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 0, out[-800:]
    assert "Sastrike stopped." in out
    assert "Traceback" not in out


def test_ui_explains_a_data_folder_it_cannot_use_instead_of_crashing(monkeypatch, tmp_path: Path) -> None:
    closed = tmp_path / "closed"
    (closed / "data").mkdir(parents=True)
    closed.chmod(0o000)
    try:
        monkeypatch.setenv("SASTRIKE_DATA_DIR", str(closed / "data"))
        result = runner.invoke(cli_mod.app, ["ui", "--no-open"])
    finally:
        closed.chmod(0o700)
    assert result.exit_code == 1
    assert "cannot use its data folder" in result.output
    assert "Traceback" not in result.output
    assert not isinstance(result.exception, PermissionError)


# --------------------------------------------------------------------------------- `sastrike ui link`
# Started in the background (Docker, `docker compose up -d`), the first-run link was only in the
# container's log. `sastrike ui link` prints it, so a start script can show it in the terminal.


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_ui_link_prints_the_link_the_running_server_printed(tmp_path: Path) -> None:
    import os
    import re
    import signal
    import subprocess
    import sys

    port = _free_port()
    env = {**os.environ, "SASTRIKE_ACCOUNT_FILE": str(tmp_path / "account.json"), "OPENAI_API_KEY": ""}
    server = subprocess.Popen(
        [sys.executable, "-m", "sastrike.cli", "ui", "--no-open", "--port", str(port)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
    )
    try:
        asked = subprocess.run(
            [sys.executable, "-m", "sastrike.cli", "ui", "link", "--port", str(port), "--wait", "30"],
            capture_output=True, text=True, env=env, timeout=60, check=False,
        )
        server.send_signal(signal.SIGTERM)
        out, _ = server.communicate(timeout=20)
    finally:
        if server.poll() is None:
            server.kill()
    assert asked.returncode == 0, asked.stdout + asked.stderr
    printed = re.search(r"http://127\.0\.0\.1:\d+/\?setup=[A-Za-z0-9_-]{16,}", out.replace("\n", ""))
    assert printed is not None, out
    assert printed.group(0) in asked.stdout.replace("\n", "")
    # nothing is left behind once the server has stopped
    assert not (tmp_path / "first-run-link").exists()


def test_ui_link_fails_plainly_when_nothing_is_running(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SASTRIKE_ACCOUNT_FILE", str(tmp_path / "account.json"))
    result = runner.invoke(cli_mod.app, ["ui", "link", "--port", str(_free_port())])
    assert result.exit_code == 1
    assert "not running" in result.output and "Traceback" not in result.output


def test_ui_link_ignores_a_link_left_behind_by_a_server_that_is_gone(monkeypatch, tmp_path: Path) -> None:
    from sastrike.dashboard import account

    path = tmp_path / "account.json"
    monkeypatch.setenv("SASTRIKE_ACCOUNT_FILE", str(path))
    account.save_first_run_link("http://127.0.0.1:1/?setup=left-over-from-a-crash", path)
    result = runner.invoke(cli_mod.app, ["ui", "link", "--port", str(_free_port())])
    assert result.exit_code == 1 and "left-over" not in result.output


def test_ui_link_points_to_sign_in_once_an_account_exists(monkeypatch, tmp_path: Path) -> None:
    from sastrike.dashboard import account

    path = tmp_path / "account.json"
    monkeypatch.setenv("SASTRIKE_ACCOUNT_FILE", str(path))
    account.register("zaid", "a long enough password", path)
    account.save_first_run_link("http://127.0.0.1:1/?setup=only-for-a-reset", path)
    with socket.socket() as listening:
        listening.bind(("127.0.0.1", 0))
        listening.listen(1)
        port = listening.getsockname()[1]
        result = runner.invoke(cli_mod.app, ["ui", "link", "--port", str(port)])
    assert result.exit_code == 0, result.output
    assert f"http://127.0.0.1:{port}" in result.output and "setup=" not in result.output


def test_the_first_run_link_file_is_private(tmp_path: Path) -> None:
    import stat

    from sastrike.dashboard import account

    path = tmp_path / "data" / "account.json"
    account.save_first_run_link("http://127.0.0.1:8765/?setup=abc", path)
    saved = account.first_run_link_path(path)
    assert account.read_first_run_link(path) == "http://127.0.0.1:8765/?setup=abc"
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    account.clear_first_run_link(path)
    assert account.read_first_run_link(path) is None
    account.clear_first_run_link(path)  # already gone: not an error

