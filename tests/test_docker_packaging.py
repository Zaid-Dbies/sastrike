"""Guards on the Docker files: the mistakes here would be security mistakes, not style ones."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _compose(name: str) -> dict:
    return yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))


def test_the_web_ui_is_published_on_this_computer_only() -> None:
    ports = _compose("docker-compose.yml")["services"]["sastrike"]["ports"]
    assert ports and all(str(p).startswith("127.0.0.1:") for p in ports)


def test_the_default_setup_does_not_hand_over_the_docker_socket() -> None:
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "docker.sock" not in text
    service = _compose("docker-compose.yml")["services"]["sastrike"]
    assert service["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in service["security_opt"]
    assert not service.get("privileged")


def test_no_compose_file_hands_over_the_docker_socket() -> None:
    assert not (ROOT / "docker-compose.php.yml").exists()
    for path in ROOT.glob("docker-compose*.yml"):
        assert "docker.sock" not in path.read_text(encoding="utf-8")


def test_the_php_tools_container_is_locked_down() -> None:
    services = _compose("docker-compose.yml")["services"]
    tools = services["php-tools"]
    assert tools["network_mode"] == "none"  # the scanned project's code runs here: no way out
    assert tools["read_only"] is True
    assert tools["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in tools["security_opt"]
    assert not tools.get("privileged")
    # Only what the worker needs to run each job as a separate user and clean up after it.
    assert sorted(tools["cap_add"]) == ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETGID", "SETUID"]
    assert tools["build"]["target"] == "worker"
    mounts = [str(v) for v in tools["volumes"]]
    assert mounts == ["php-work:/php-work"]  # never Sastrike's own data (the API key, the account)


def test_the_package_download_container_never_sees_the_code_or_the_data() -> None:
    services = _compose("docker-compose.yml")["services"]
    composer = services["php-composer"]
    assert [str(v) for v in composer["volumes"]] == ["php-composer:/php-composer"]
    assert composer["read_only"] is True and composer["cap_drop"] == ["ALL"]
    assert "network_mode" not in composer  # it downloads packages, so it has a network


def test_sastrike_is_told_where_the_shared_folders_are() -> None:
    service = _compose("docker-compose.yml")["services"]["sastrike"]
    env = service["environment"]
    assert env["SASTRIKE_PHP_WORK"] == "/php-work" and env["SASTRIKE_PHP_COMPOSER"] == "/php-composer"
    mounts = [str(v) for v in service["volumes"]]
    assert "php-work:/php-work" in mounts and "php-composer:/php-composer" in mounts


def test_private_files_never_enter_the_image() -> None:
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    for name in (".env", ".env.*", "runs", "kb", "targets", ".git"):
        assert name in ignored
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY . " not in dockerfile  # only named folders are copied


def test_the_image_runs_as_a_normal_user_and_checks_its_downloads() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "\nUSER sastrike\n" in dockerfile
    assert "sha256sum -c" in dockerfile
    assert "SASTRIKE_CONTAINER=1" in dockerfile and "SASTRIKE_DATA_DIR=/data" in dockerfile
