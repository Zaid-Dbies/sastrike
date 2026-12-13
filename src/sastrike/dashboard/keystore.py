"""Where the model provider's API key is kept when it is entered in the web UI.

It goes into one line of the repo's `.env` file, the same place the command line reads it from, in a
file only the owner can read. This module never returns the key and never logs it.

A key pasted into a web form is untrusted text. If it could contain a line break it could add other
settings to `.env` (for example a different provider address, sending the user's code somewhere else),
so anything that is not a plain key-shaped token is refused before the file is touched.
"""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path
from typing import Literal

from sastrike.config import REPO_ROOT

ENV_PATH: Path = REPO_ROOT / ".env"


def default_env_path() -> Path:
    """The file the API key is saved to: Sastrike's own `.env`, or the data folder's when one is set."""
    from sastrike.config import data_dir_is_set, data_root

    return data_root() / ".env" if data_dir_is_set() else ENV_PATH
KEY_NAME = "OPENAI_API_KEY"
PROVIDER_NAME = "SASTRIKE_PROVIDER"
MODEL_NAME = "SASTRIKE_MODEL"
_KEY_RE = re.compile(r"^[A-Za-z0-9_\-.]{20,300}$")


def _line_re(name: str) -> re.Pattern[str]:
    return re.compile(rf"^\s*(?:export\s+)?{re.escape(name)}\s*=(.*)$")


class InvalidKeyError(ValueError):
    """The text is not a usable key; `str(exc)` is safe to show the user."""


class InvalidChoiceError(ValueError):
    """The provider or model is not one that can be saved; `str(exc)` is safe to show the user."""


def file_value(env_path: Path, name: str = KEY_NAME) -> str:
    """The value of `name` in the file, or "". Never use this to show a key."""
    try:
        lines = env_path.read_text(encoding="utf-8").split("\n")
    except (OSError, UnicodeDecodeError):
        return ""
    pattern = _line_re(name)
    value = ""
    for line in lines:
        m = pattern.match(line)
        if m:
            value = m.group(1).strip().strip("'\"")
    return value


def key_source(env_path: Path = ENV_PATH, name: str = KEY_NAME) -> Literal["shell", "env_file", "missing"]:
    """Where the key in use comes from. A key exported in the shell always wins over the file."""
    if os.environ.get(name, "").strip():
        return "shell"
    return "env_file" if file_value(env_path, name) else "missing"


def _write_settings(env_path: Path, values: dict[str, str | None]) -> None:
    """Set (or, for None, remove) each `NAME=value` line, keeping every other line exactly as it was.
    The file ends up readable by the owner only. Values must already be checked: nothing here may
    contain a line break."""
    try:
        existing = env_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        existing = ""
    # Split on real line feeds only: splitlines() also breaks on characters such as U+2028, which would
    # turn the rest of a value into a line, and so a setting, of its own.
    out = existing.removesuffix("\n").split("\n") if existing else []
    for name, value in values.items():
        if value is not None and ("\n" in value or "\r" in value):
            raise ValueError("a setting may not contain a line break")
        pattern = _line_re(name)
        kept: list[str] = []
        replaced = False
        for line in out:
            if pattern.match(line):
                if value is not None and not replaced:
                    kept.append(f"{name}={value}")
                    replaced = True
                continue  # drop a duplicate line rather than leave an old value behind
            kept.append(line)
        if value is not None and not replaced:
            kept.append(f"{name}={value}")
        out = kept
    text = "\n".join(out) + "\n" if out else ""

    env_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".env.", suffix=".tmp", dir=env_path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, env_path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def checked_key(key: str) -> str:
    key = key.strip() if isinstance(key, str) else ""
    if not _KEY_RE.fullmatch(key):
        raise InvalidKeyError(
            "That does not look like an API key. Paste the key only: 20 to 300 letters, digits, dashes, "
            "underscores or dots, with no spaces or line breaks."
        )
    return key


def save_api_key(key: str, env_path: Path = ENV_PATH, name: str = KEY_NAME) -> None:
    """Write the key into `env_path` under `name`, replacing only an existing line for that name (or
    adding one) and keeping every other line exactly as it was."""
    _write_settings(env_path, {name: checked_key(key)})


def checked_choice(provider: str, model: str | None, current: str | None = None) -> tuple[str, str | None]:
    """(provider, model or None) when both can be saved from the web UI, else InvalidChoiceError.
    A provider the UI does not offer (`custom`) is accepted only when it is `current`, the one already
    in use: its key and model can be changed, but the web UI cannot switch to it."""
    from sastrike.router.providers import MODEL_NAME_RE, PROVIDERS

    name = provider.strip().lower() if isinstance(provider, str) else ""
    info = PROVIDERS.get(name)
    if info is None or not (info.in_ui or name == current):
        raise InvalidChoiceError("Choose one of the listed providers.")
    model = model.strip() if isinstance(model, str) else ""
    if model and not MODEL_NAME_RE.fullmatch(model):
        raise InvalidChoiceError(
            "That does not look like a model name. Use the name the provider lists, for example "
            "claude-opus-5-5: letters, digits, dots, dashes, colons or slashes, with no spaces."
        )
    if info.needs_model and not model:
        raise InvalidChoiceError(f"{info.label} has no built-in model list. Type the name of the model to use.")
    return name, model or None


def save_setup(
    env_path: Path, *, key: str | None = None, key_env: str = KEY_NAME, provider: str | None = None, model: str | None = None
) -> None:
    """Save a key (when given) and the provider and model choice (when a provider is given) in one
    write, so the file never holds a new key with an old choice. Values must already be checked
    (`checked_key`, `checked_choice`)."""
    values: dict[str, str | None] = {}
    if key is not None:
        values[key_env] = key
    if provider is not None:
        values[PROVIDER_NAME] = provider
        values[MODEL_NAME] = model
    if values:
        _write_settings(env_path, values)
