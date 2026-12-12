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
