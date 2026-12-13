"""Where the API key is kept: one line of the repo's .env, readable only by the owner. A pasted key must
never be able to add or change any other line of that file."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest
from fake_secrets import OPENAI_STYLE_KEY as GOOD

from sastrike.dashboard import keystore


def test_save_creates_file_0600_with_one_line(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    keystore.save_api_key(GOOD, env)
    assert env.read_text(encoding="utf-8") == f"OPENAI_API_KEY={GOOD}\n"
    assert stat.S_IMODE(env.stat().st_mode) == 0o600


def test_save_strips_surrounding_whitespace(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    keystore.save_api_key(f"  {GOOD}\n", env)
    assert env.read_text(encoding="utf-8") == f"OPENAI_API_KEY={GOOD}\n"


def test_save_replaces_only_the_key_line_and_keeps_the_rest(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("# note\nOPENAI_BASE_URL=http://x\nOPENAI_API_KEY=old\nOTHER=1\n", encoding="utf-8")
    keystore.save_api_key(GOOD, env)
    assert env.read_text(encoding="utf-8") == f"# note\nOPENAI_BASE_URL=http://x\nOPENAI_API_KEY={GOOD}\nOTHER=1\n"
    assert stat.S_IMODE(env.stat().st_mode) == 0o600


def test_save_appends_when_the_file_has_no_key_line_and_no_final_newline(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("OTHER=1", encoding="utf-8")
    keystore.save_api_key(GOOD, env)
    assert env.read_text(encoding="utf-8") == f"OTHER=1\nOPENAI_API_KEY={GOOD}\n"


def test_save_leaves_a_commented_out_key_line_alone(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("# OPENAI_API_KEY=example\n", encoding="utf-8")
    keystore.save_api_key(GOOD, env)
    assert env.read_text(encoding="utf-8") == f"# OPENAI_API_KEY=example\nOPENAI_API_KEY={GOOD}\n"


@pytest.mark.parametrize(
    "bad",
    ["", "short", GOOD + "\nOPENAI_BASE_URL=http://evil", GOOD + "\r\nX=1", "a b " * 10, GOOD + "=x", GOOD + "#c", "x" * 301],
)
def test_save_rejects_keys_that_could_inject_lines(tmp_path: Path, bad: str) -> None:
    env = tmp_path / ".env"
    with pytest.raises(keystore.InvalidKeyError):
        keystore.save_api_key(bad, env)
    assert not env.exists()


def test_rejected_key_leaves_an_existing_file_untouched(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("OPENAI_API_KEY=old\n", encoding="utf-8")
    with pytest.raises(keystore.InvalidKeyError):
        keystore.save_api_key(GOOD + "\nX=1", env)
    assert env.read_text(encoding="utf-8") == "OPENAI_API_KEY=old\n"


def test_key_source_shell_beats_file(monkeypatch, tmp_path: Path) -> None:
    env = tmp_path / ".env"
    keystore.save_api_key(GOOD, env)
    monkeypatch.setenv("OPENAI_API_KEY", "from-the-shell")
    assert keystore.key_source(env) == "shell"


def test_key_source_env_file_when_shell_is_empty(monkeypatch, tmp_path: Path) -> None:
    env = tmp_path / ".env"
    keystore.save_api_key(GOOD, env)
    monkeypatch.setenv("OPENAI_API_KEY", "")
    assert keystore.key_source(env) == "env_file"
    monkeypatch.delenv("OPENAI_API_KEY")
    assert keystore.key_source(env) == "env_file"


@pytest.mark.parametrize("content", [None, "", "OPENAI_API_KEY=\n", "# OPENAI_API_KEY=x\n", "OTHER=1\n"])
def test_key_source_missing(monkeypatch, tmp_path: Path, content: str | None) -> None:
    env = tmp_path / ".env"
    if content is not None:
        env.write_text(content, encoding="utf-8")
    monkeypatch.setenv("OPENAI_API_KEY", "")
    assert keystore.key_source(env) == "missing"


def test_settings_reads_the_repo_env_from_another_cwd(monkeypatch, tmp_path: Path) -> None:
    from sastrike import config as config_mod

    root_env = tmp_path / "root" / ".env"
    root_env.parent.mkdir()
    root_env.write_text("OPENAI_BASE_URL=http://from-root.example\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / ".env").write_text("OPENAI_BASE_URL=http://from-cwd.example\n", encoding="utf-8")
    monkeypatch.chdir(elsewhere)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.setattr(config_mod, "ENV_FILES", (str(root_env),))
    assert config_mod.load_settings().openai_base_url == "http://from-root.example"


def test_default_env_file_is_the_repo_one_only() -> None:
    from sastrike import config as config_mod

    assert config_mod.ENV_FILES == (str(config_mod.REPO_ROOT / ".env"),)
    assert keystore.ENV_PATH == config_mod.REPO_ROOT / ".env"


def test_save_does_not_turn_odd_characters_inside_a_value_into_new_lines(tmp_path: Path) -> None:
    """Python's splitlines() also breaks on characters such as U+2028; a value holding one must stay
    one line, or the text after it would become a setting of its own."""
    env = tmp_path / ".env"
    env.write_text("NOTE=x\u2028SASTRIKE_PROVIDER=custom\nOTHER=1\n", encoding="utf-8")
    keystore.save_api_key(GOOD, env)
    assert env.read_text(encoding="utf-8") == f"NOTE=x\u2028SASTRIKE_PROVIDER=custom\nOTHER=1\nOPENAI_API_KEY={GOOD}\n"


def test_key_provider_and_model_are_saved_in_one_write(tmp_path: Path, monkeypatch) -> None:
    env = tmp_path / ".env"
    writes = []
    real = keystore.os.replace
    monkeypatch.setattr(keystore.os, "replace", lambda a, b: (writes.append(b), real(a, b))[1])
    keystore.save_setup(env, key=GOOD, key_env="ANTHROPIC_API_KEY", provider="anthropic", model="claude-opus-5-5")
    assert len(writes) == 1
    assert env.read_text(encoding="utf-8") == f"ANTHROPIC_API_KEY={GOOD}\nSASTRIKE_PROVIDER=anthropic\nSASTRIKE_MODEL=claude-opus-5-5\n"
