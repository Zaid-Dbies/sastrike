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
_KEY_RE = re.compile(r"^[A-Za-z0-9_\-.]{20,300}$")
_LINE_RE = re.compile(rf"^\s*(?:export\s+)?{KEY_NAME}\s*=(.*)$")


class InvalidKeyError(ValueError):
    """The text is not a usable key; `str(exc)` is safe to show the user."""


def _file_value(env_path: Path) -> str:
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return ""
    value = ""
    for line in lines:
        m = _LINE_RE.match(line)
        if m:
            value = m.group(1).strip().strip("'\"")
    return value


def key_source(env_path: Path = ENV_PATH) -> Literal["shell", "env_file", "missing"]:
    """Where the key in use comes from. A key exported in the shell always wins over the file."""
    if os.environ.get(KEY_NAME, "").strip():
        return "shell"
    return "env_file" if _file_value(env_path) else "missing"


def save_api_key(key: str, env_path: Path = ENV_PATH) -> None:
    """Write the key into `env_path`, replacing only an existing `OPENAI_API_KEY=` line (or adding one)
    and keeping every other line exactly as it was. The file ends up readable by the owner only."""
    key = key.strip() if isinstance(key, str) else ""
    if not _KEY_RE.fullmatch(key):
        raise InvalidKeyError(
            "That does not look like an API key. Paste the key only: 20 to 300 letters, digits, dashes, "
            "underscores or dots, with no spaces or line breaks."
        )

    try:
        existing = env_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        existing = ""
    new_line = f"{KEY_NAME}={key}"
    out: list[str] = []
    replaced = False
    for line in existing.splitlines():
        if _LINE_RE.match(line):
            if not replaced:
                out.append(new_line)
                replaced = True
            continue  # drop a duplicate key line rather than leave an old key behind
        out.append(line)
    if not replaced:
        out.append(new_line)
    text = "\n".join(out) + "\n"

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
