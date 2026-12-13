"""SASTRIKE_DATA_DIR: one folder for everything Sastrike writes (scans, memory, uploads, the API key,
consent). In a container that folder is a volume, so the data survives when the container is replaced."""

from __future__ import annotations

from pathlib import Path

from sastrike import config as config_mod
from sastrike.config import load_config
from sastrike.dashboard import keystore
from sastrike.redaction import consent


def test_without_the_setting_everything_stays_next_to_the_code(monkeypatch) -> None:
    monkeypatch.delenv("SASTRIKE_DATA_DIR", raising=False)
    cfg, _, _ = load_config()
    assert config_mod.data_root() == config_mod.REPO_ROOT
    assert cfg.runs_path() == config_mod.REPO_ROOT / "runs"
    assert cfg.live_path() == config_mod.REPO_ROOT / cfg.live.live_dir  # (kb_path is redirected by conftest)
    assert config_mod.targets_path() == config_mod.REPO_ROOT / "targets"
    assert keystore.default_env_path() == config_mod.REPO_ROOT / ".env"
    assert config_mod.env_files() == config_mod.ENV_FILES


def test_with_the_setting_all_written_data_moves_under_it(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SASTRIKE_DATA_DIR", str(tmp_path / "data"))
    cfg, _, _ = load_config()
    data = tmp_path / "data"
    assert config_mod.data_root() == data
    assert cfg.runs_path() == data / "runs"
    assert cfg.live_path() == data / cfg.live.live_dir
    assert config_mod.targets_path() == data / "targets"
    assert keystore.default_env_path() == data / ".env"
    assert config_mod.env_files() == (str(data / ".env"),)
    assert consent._consent_path(cfg.redaction) == data / "consent.json"


def test_the_key_saved_in_the_data_folder_is_the_one_that_is_read(monkeypatch, tmp_path: Path) -> None:
    from fake_secrets import OPENAI_STYLE_KEY

    monkeypatch.setenv("SASTRIKE_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    keystore.save_api_key(OPENAI_STYLE_KEY, keystore.default_env_path())
    assert config_mod.load_settings().openai_api_key == OPENAI_STYLE_KEY
    assert keystore.key_source(keystore.default_env_path()) == "env_file"


def test_an_absolute_runs_dir_in_the_config_still_wins(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SASTRIKE_DATA_DIR", str(tmp_path / "data"))
    cfg, _, _ = load_config()
    cfg.runs_dir = str(tmp_path / "elsewhere")
    assert cfg.runs_path() == tmp_path / "elsewhere"


def test_a_consent_file_set_explicitly_in_the_config_is_respected(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SASTRIKE_DATA_DIR", str(tmp_path / "data"))
    cfg, _, _ = load_config()
    cfg.redaction.consent_file = str(tmp_path / "my-consent.json")
    assert consent._consent_path(cfg.redaction) == tmp_path / "my-consent.json"


def test_the_account_follows_the_data_folder_unless_set_explicitly(monkeypatch, tmp_path: Path) -> None:
    from sastrike.dashboard import account

    monkeypatch.setenv("SASTRIKE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("SASTRIKE_ACCOUNT_FILE", raising=False)
    assert account.default_path() == tmp_path / "data" / "account.json"
    monkeypatch.setenv("SASTRIKE_ACCOUNT_FILE", str(tmp_path / "mine.json"))
    assert account.default_path() == tmp_path / "mine.json"


# ------------------------------------------------------------------ a data folder Sastrike cannot use


def test_no_problem_when_no_data_folder_is_set(monkeypatch) -> None:
    monkeypatch.delenv("SASTRIKE_DATA_DIR", raising=False)
    assert config_mod.data_dir_problem() is None


def test_no_problem_with_a_folder_it_can_write(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SASTRIKE_DATA_DIR", str(tmp_path / "data"))
    assert config_mod.data_dir_problem() is None
    assert (tmp_path / "data").is_dir()


def test_a_folder_behind_a_closed_parent_is_reported_in_plain_words(monkeypatch, tmp_path: Path) -> None:
    """Seen on Linux when the data folder was put inside /root: that folder is closed to the
    container's user, and Sastrike used to end in a stack trace."""
    closed = tmp_path / "closed"
    (closed / "data").mkdir(parents=True)
    closed.chmod(0o000)
    try:
        monkeypatch.setenv("SASTRIKE_DATA_DIR", str(closed / "data"))
        problem = config_mod.data_dir_problem()
    finally:
        closed.chmod(0o700)
    assert problem is not None
    assert str(closed / "data") in problem
    assert "SASTRIKE_DATA" in problem and "10001" in problem


def test_a_folder_it_cannot_write_is_reported(monkeypatch, tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    data.chmod(0o500)
    try:
        monkeypatch.setenv("SASTRIKE_DATA_DIR", str(data))
        problem = config_mod.data_dir_problem()
    finally:
        data.chmod(0o700)
    assert problem is not None and str(data) in problem
