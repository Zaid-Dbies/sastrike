"""Scanning a folder when Sastrike runs in Docker.

A container sees none of the computer's folders, so a path typed on the New scan screen ("/Users/me/
code/my-app") did not exist for it and the scan was refused with "That folder does not exist." The
compose file now shares one folder of projects with the container; the web UI lists what is in it and
accepts the path as the user knows it on their own computer."""

from __future__ import annotations

from pathlib import Path

import pytest
from test_dashboard import _client

from sastrike.config import load_config
from sastrike.dashboard import setup_checks, uploads
from sastrike.dashboard.server import RunRegistry, create_app
from sastrike.dashboard.uploads import SharedFolder

HOST = "/Users/me/code"


def _shared(tmp_path: Path, host: str = HOST) -> SharedFolder:
    inside = tmp_path / "home" / "projects"
    (inside / "my-app" / "src").mkdir(parents=True)
    (inside / "other").mkdir()
    (inside / ".cache").mkdir()
    (inside / "notes.txt").write_text("x", encoding="utf-8")
    return SharedFolder(inside=inside, host=host)


# ------------------------------------------------------------------ the mapping itself


def test_a_path_as_the_user_knows_it_becomes_the_path_the_container_sees(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    assert shared.to_inside("/Users/me/code/my-app") == shared.inside / "my-app"
    assert shared.to_inside("/Users/me/code/my-app/src/") == shared.inside / "my-app" / "src"
    assert shared.to_inside("  /Users/me/code/my-app  ") == shared.inside / "my-app"


@pytest.mark.parametrize(
    "typed",
    [
        "/Users/me/code",  # the shared folder itself is not one project
        "/Users/me/codex/app",  # a neighbour whose name only starts the same
        "/Users/me/other/app",
        "/Users/me/code/../.ssh",
        "/Users/me/code/app/../../.ssh",
        "my-app",
        "",
    ],
)
def test_a_path_outside_the_shared_folder_is_not_mapped(tmp_path: Path, typed: str) -> None:
    assert _shared(tmp_path).to_inside(typed) is None


def test_a_windows_path_is_mapped_too(tmp_path: Path) -> None:
    shared = _shared(tmp_path, host=r"C:\Users\me\code")
    assert shared.to_inside(r"C:\Users\me\code\my-app\src") == shared.inside / "my-app" / "src"
    assert shared.to_inside(r"c:\users\me\code\my-app") == shared.inside / "my-app"
    assert shared.to_inside(r"C:\Users\me\code\..\secret") is None


def test_a_shared_folder_whose_place_on_the_computer_is_unknown_maps_nothing(tmp_path: Path) -> None:
    """`docker compose up` with no SASTRIKE_PROJECTS and no PWD gives a relative "./projects"."""
    shared = _shared(tmp_path, host="./projects")
    assert shared.to_inside("./projects/my-app") is None
    assert shared.host_known is False


def test_the_projects_in_the_shared_folder_are_listed_without_files_or_hidden_folders(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    assert shared.projects() == [
        {"name": "my-app", "path": "/Users/me/code/my-app"},
        {"name": "other", "path": "/Users/me/code/other"},
    ]
    unknown = SharedFolder(inside=shared.inside, host="./projects")
    assert unknown.projects()[0] == {"name": "my-app", "path": str(shared.inside / "my-app")}


def test_a_shared_folder_that_is_missing_lists_nothing(tmp_path: Path) -> None:
    assert SharedFolder(inside=tmp_path / "nope", host=HOST).projects() == []


def test_the_shared_folder_comes_from_the_environment(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv(uploads.HOST_PROJECTS_ENV, raising=False)
    assert uploads.shared_from_env(tmp_path) is None
    monkeypatch.setenv(uploads.HOST_PROJECTS_ENV, "  /Users/me/code/  ")
    assert uploads.shared_from_env(tmp_path) == SharedFolder(inside=tmp_path / "projects", host="/Users/me/code")


# ------------------------------------------------------------------ through the web UI's routes


class _Manager:
    def __init__(self) -> None:
        self.targets: list[Path] = []
        self.active_run_id = None

    async def create_scan(self, target, *, budget_usd=None, mode="auto", no_audit=False):
        self.targets.append(target)
        return "20260101-000000-abcdef"


@pytest.fixture
def docker_app(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(setup_checks, "engine_states", lambda cfg: [])
    monkeypatch.setattr(setup_checks, "docker_state", lambda: {"ok": True, "detail": ""})
    cfg, _, _ = load_config()
    shared = _shared(tmp_path)
    manager = _Manager()
    app = create_app(
        cfg,
        RunRegistry(tmp_path / "runs"),
        control=True,
        manager=manager,
        account_path=tmp_path / "account.json",
        env_path=tmp_path / ".env",
        targets_dir=tmp_path / "targets",
        home=tmp_path / "home",
        shared_folder=shared,
    )
    return app, manager, shared


def _scan(app, path: str):
    return _client(app).post("/api/scans", json={"target_path": path, "budget_usd": 5, "mode": "auto", "no_audit": False})


def test_the_new_scan_screen_is_told_what_can_be_scanned(docker_app) -> None:
    app, _, shared = docker_app
    body = _client(app).get("/api/folders").json()
    assert body == {
        "shared": True,
        "host": HOST,
        "host_known": True,
        "inside": str(shared.inside),
        "projects": [
            {"name": "my-app", "path": "/Users/me/code/my-app"},
            {"name": "other", "path": "/Users/me/code/other"},
        ],
    }


def test_a_scan_starts_from_the_path_as_typed_on_the_users_own_computer(docker_app) -> None:
    app, manager, shared = docker_app
    assert _scan(app, "/Users/me/code/my-app").status_code == 200
    assert _scan(app, "/Users/me/code/my-app/src").status_code == 200
    assert manager.targets == [(shared.inside / "my-app").resolve(), (shared.inside / "my-app" / "src").resolve()]


def test_the_path_inside_the_container_still_works(docker_app) -> None:
    app, manager, shared = docker_app
    assert _scan(app, str(shared.inside / "other")).status_code == 200
    assert manager.targets == [(shared.inside / "other").resolve()]


def test_a_folder_that_is_not_shared_is_refused_with_what_to_do_about_it(docker_app) -> None:
    app, manager, _ = docker_app
    for typed in ["/Users/me/Desktop/elsewhere", "/Users/me/code/not-there"]:
        resp = _scan(app, typed)
        assert resp.status_code == 422
        detail = resp.json()["detail"]
        assert "Docker" in detail and HOST in detail and "zip" in detail and "SASTRIKE_PROJECTS" in detail
    assert manager.targets == []


def test_the_shared_folder_cannot_be_used_to_step_outside_it(docker_app, tmp_path: Path) -> None:
    app, manager, shared = docker_app
    secret = tmp_path / "secret"
    secret.mkdir()
    (shared.inside / "link").symlink_to(secret, target_is_directory=True)
    for typed in ["/Users/me/code/link", "/Users/me/code/my-app/../../../secret", "/Users/me/code"]:
        assert _scan(app, typed).status_code == 422, typed
    assert manager.targets == []


def test_without_docker_nothing_is_shared_and_paths_are_used_as_typed(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv(uploads.HOST_PROJECTS_ENV, raising=False)
    monkeypatch.setattr(setup_checks, "engine_states", lambda cfg: [])
    monkeypatch.setattr(setup_checks, "docker_state", lambda: {"ok": True, "detail": ""})
    cfg, _, _ = load_config()
    home = tmp_path / "home"
    (home / "code" / "app").mkdir(parents=True)
    manager = _Manager()
    app = create_app(
        cfg, RunRegistry(tmp_path / "runs"), control=True, manager=manager, account_path=tmp_path / "account.json",
        env_path=tmp_path / ".env", targets_dir=tmp_path / "targets", home=home,
    )
    assert _client(app).get("/api/folders").json() == {"shared": False, "host": "", "host_known": False, "inside": "", "projects": []}
    assert _scan(app, str(home / "code" / "app")).status_code == 200
    missing = _scan(app, str(home / "code" / "nope"))
    assert missing.status_code == 422 and missing.json()["detail"] == "That folder does not exist."
