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


def test_the_php_add_on_is_a_separate_file_that_says_what_it_grants() -> None:
    text = (ROOT / "docker-compose.php.yml").read_text(encoding="utf-8")
    assert "/var/run/docker.sock" in text
    assert "full control of Docker" in text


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
