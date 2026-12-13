"""Running inside the Docker image (`SASTRIKE_CONTAINER=1`, set by the image itself).

Inside a container the server has to listen on every interface of the container, or the published port
reaches nothing. Who can reach that port is then decided by how it is published (the compose file
publishes it on 127.0.0.1 only). The address shown to the person stays the local one."""

from __future__ import annotations

from sastrike.config import load_config
from sastrike.dashboard import server as server_mod
from sastrike.dashboard import setup_checks


def test_outside_a_container_the_server_listens_on_loopback_only(monkeypatch) -> None:
    monkeypatch.delenv("SASTRIKE_CONTAINER", raising=False)
    cfg, _, _ = load_config()
    assert server_mod.bind_host(cfg) == "127.0.0.1"


def test_inside_a_container_it_listens_on_all_container_interfaces(monkeypatch) -> None:
    monkeypatch.setenv("SASTRIKE_CONTAINER", "1")
    cfg, _, _ = load_config()
    assert server_mod.bind_host(cfg) == "0.0.0.0"
    assert server_mod.public_url(cfg) == f"http://127.0.0.1:{cfg.dashboard.port}"


def test_any_other_value_does_not_switch_it_on(monkeypatch) -> None:
    monkeypatch.setenv("SASTRIKE_CONTAINER", "yes please")
    cfg, _, _ = load_config()
    assert server_mod.bind_host(cfg) == "127.0.0.1"


def test_in_a_container_a_stopped_tools_container_is_named_with_the_one_command(monkeypatch) -> None:
    from sastrike.engine.php import spool

    monkeypatch.setenv("SASTRIKE_CONTAINER", "1")
    row = setup_checks.engine_row("php_parser", False, spool.NOT_RUNNING)
    assert row["detail"] == "The PHP tools container is not running."
    assert row["fix"] == setup_checks.CONTAINER_PHP_FIX == "docker compose up"


def test_in_a_container_started_without_compose_the_hint_is_the_same(monkeypatch) -> None:
    monkeypatch.setenv("SASTRIKE_CONTAINER", "1")
    for detail in ("docker not found on PATH", "image not present: sastrike/php-tools:8.3"):
        row = setup_checks.engine_row("psalm", False, detail)
        assert row["detail"] == "The PHP tools container is not running."
        assert row["fix"] == "docker compose up"
        assert "uv run" not in row["fix"] and "docker.sock" not in row["fix"]


def test_in_a_container_docker_itself_is_not_needed(monkeypatch, tmp_path) -> None:
    import time

    monkeypatch.setenv("SASTRIKE_CONTAINER", "1")
    monkeypatch.setenv("SASTRIKE_PHP_WORK", str(tmp_path))
    state = setup_checks.docker_state()
    assert state["ok"] is False and "PHP tools container is not running" in state["detail"]
    (tmp_path / "spool").mkdir()
    (tmp_path / "spool" / "alive").write_text(str(time.time()), encoding="utf-8")
    state = setup_checks.docker_state()
    assert state["ok"] is True and "own container" in state["detail"]


def test_the_shown_address_uses_the_port_the_container_is_published_on(monkeypatch) -> None:
    monkeypatch.setenv("SASTRIKE_CONTAINER", "1")
    monkeypatch.setenv("SASTRIKE_PUBLIC_PORT", "9000")
    cfg, _, _ = load_config()
    assert server_mod.public_url(cfg) == "http://127.0.0.1:9000"


def test_a_nonsense_published_port_is_ignored(monkeypatch) -> None:
    monkeypatch.setenv("SASTRIKE_CONTAINER", "1")
    for bad in ("", "abc", "0", "70000", "80; rm"):
        monkeypatch.setenv("SASTRIKE_PUBLIC_PORT", bad)
        cfg, _, _ = load_config()
        assert server_mod.public_url(cfg) == f"http://127.0.0.1:{cfg.dashboard.port}"


def test_outside_a_container_the_published_port_setting_does_nothing(monkeypatch) -> None:
    monkeypatch.delenv("SASTRIKE_CONTAINER", raising=False)
    monkeypatch.setenv("SASTRIKE_PUBLIC_PORT", "9000")
    cfg, _, _ = load_config()
    assert server_mod.public_url(cfg) == f"http://{cfg.dashboard.host}:{cfg.dashboard.port}"
