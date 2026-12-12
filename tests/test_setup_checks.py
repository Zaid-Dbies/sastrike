"""The Setup screen's engine lines: short and plain, without raw tool errors or local paths."""

from __future__ import annotations

from sastrike.dashboard import setup_checks


def test_docker_errors_become_one_plain_sentence_without_paths() -> None:
    raw = "docker daemon not available: Cannot connect to the Docker daemon at unix:///Users/someone/.docker/run/docker.sock. Is the docker daemon running?"
    row = setup_checks.engine_row("psalm", False, raw)
    assert row == {"name": "psalm", "ok": False, "detail": "Needs Docker, which is not running.", "fix": "Start Docker, then reload this page"}
    assert "/Users/" not in str(row)


def test_missing_tool_points_at_the_install_command() -> None:
    row = setup_checks.engine_row("opengrep", False, "binary not found")
    assert row["fix"] == setup_checks.INSTALL_HINT and row["detail"] == "binary not found"


def test_working_engine_shows_its_version_and_no_fix() -> None:
    assert setup_checks.engine_row("bandit", True, "bandit 1.9.4") == {"name": "bandit", "ok": True, "detail": "bandit 1.9.4", "fix": ""}


def test_a_bare_number_is_not_shown_as_a_version() -> None:
    assert setup_checks.engine_row("treesitter", True, "0")["detail"] == ""
    assert setup_checks.engine_row("treesitter", True, 0)["detail"] == ""


def test_long_details_are_cut_and_home_paths_removed() -> None:
    row = setup_checks.engine_row("x", False, "failed at /Users/someone/secret/project " + "y" * 500)
    assert len(row["detail"]) <= 160 and "/Users/someone" not in row["detail"]


def test_a_missing_tools_image_is_not_reported_as_docker_being_off() -> None:
    """Docker can be running while the PHP tools image has simply not been built. Telling the user to
    "start Docker" then is wrong, and they can never fix it by following the advice."""
    raw = "image not present: sastrike/php-tools:8.3 (run `sastrike engines install` or docker build -f docker/php-tools/Dockerfile .)"
    row = setup_checks.engine_row("php_parser", False, raw)
    assert row["detail"] == "The PHP tools have not been installed yet."
    assert row["fix"] == setup_checks.INSTALL_HINT
    assert "Docker, which is not running" not in row["detail"]


def test_setup_state_says_whether_php_can_be_analysed(monkeypatch) -> None:
    monkeypatch.setattr(setup_checks, "docker_state", lambda: {"ok": True, "detail": "running"})
    monkeypatch.setattr(setup_checks, "engine_states", lambda cfg: [setup_checks.engine_row("php_parser", False, "image not present: x")])
    state = setup_checks.setup_state(None)
    assert state["php"] == {"ok": False, "detail": "The PHP tools have not been installed yet.", "fix": setup_checks.INSTALL_HINT}
    monkeypatch.setattr(setup_checks, "engine_states", lambda cfg: [setup_checks.engine_row("php_parser", True, "8.3")])
    assert setup_checks.setup_state(None)["php"]["ok"] is True
