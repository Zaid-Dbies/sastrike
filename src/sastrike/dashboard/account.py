"""The one local account that guards the web UI.

Sastrike runs on the user's own machine, for one person. The account keeps other people who can reach
the browser or the port on that machine out of the UI. It does not encrypt anything: findings, reports
and the API key stay ordinary files the operating-system user can read.

The password is never stored. Only a scrypt hash with a random salt is written, to a file only the owner
can read. Sessions and the failed-login counter live in memory, so restarting the server signs the user out.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from collections.abc import Callable
from pathlib import Path

ACCOUNT_PATH: Path = Path.home() / ".sastrike" / "account.json"


def default_path() -> Path:
    """Where the account lives. `SASTRIKE_ACCOUNT_FILE` overrides it (the tests use that so they never
    touch a real account)."""
    override = os.environ.get("SASTRIKE_ACCOUNT_FILE")
    if override:
        return Path(override).expanduser()
    data = os.environ.get("SASTRIKE_DATA_DIR", "").strip()
    # With one data folder set (a container's volume), the account lives there with everything else.
    return Path(data).expanduser() / "account.json" if data else ACCOUNT_PATH

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
MIN_PASSWORD = 12
MAX_PASSWORD = 200

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16
KEY_BYTES = 32
# scrypt needs about 128 * n * r bytes; OpenSSL's default ceiling is 32 MiB, exactly that figure at these
# parameters, so the limit is raised a little to leave headroom.
SCRYPT_MAXMEM = 64 * 1024 * 1024

SESSION_SECONDS = 12 * 3600
MAX_FAILURES = 5
LOCKOUT_SECONDS = 60


class AccountError(ValueError):
    """A problem the user can fix; `str(exc)` is safe to show them."""


class AccountExistsError(AccountError):
    pass


def _hash(password: str, salt: bytes, *, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=SCRYPT_MAXMEM, dklen=KEY_BYTES)


def exists(path: Path = ACCOUNT_PATH) -> bool:
    return path.is_file()


def register(username: str, password: str, path: Path = ACCOUNT_PATH) -> None:
    """Create the account. Possible once: a second call raises `AccountExistsError` and changes nothing."""
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        raise AccountError("The username must be 3 to 32 characters: letters, digits, dot, dash or underscore.")
    if not isinstance(password, str) or not (MIN_PASSWORD <= len(password) <= MAX_PASSWORD):
        raise AccountError(f"The password must be {MIN_PASSWORD} to {MAX_PASSWORD} characters long.")
    if exists(path):
        raise AccountExistsError("An account already exists on this computer.")

    salt = secrets.token_bytes(SALT_BYTES)
    record = {
        "username": username,
        "salt": salt.hex(),
        "hash": _hash(password, salt).hex(),
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    try:
        # O_EXCL: two registrations racing each other cannot both win, and a planted symlink is not followed.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError as exc:
        raise AccountExistsError("An account already exists on this computer.") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    os.chmod(path, 0o600)


def verify(username: str, password: str, path: Path = ACCOUNT_PATH) -> bool:
    """True only for the stored username with the right password. Does the same amount of hashing
    whether the username is wrong, the password is wrong, or there is no usable account file, so the
    time taken does not reveal which."""
    record: dict | None = None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        salt = bytes.fromhex(loaded["salt"])
        stored = bytes.fromhex(loaded["hash"])
        if isinstance(loaded.get("username"), str) and loaded["n"] == SCRYPT_N and len(stored) == KEY_BYTES:
            record = {"username": loaded["username"], "salt": salt, "hash": stored, "r": loaded["r"], "p": loaded["p"]}
    except (OSError, ValueError, KeyError, TypeError):
        record = None

    if not isinstance(username, str) or not isinstance(password, str) or len(password) > MAX_PASSWORD:
        username, password = "", ""
    if record is None:
        _hash(password, b"\0" * SALT_BYTES)
        return False
    try:
        candidate = _hash(password, record["salt"], r=record["r"], p=record["p"])
    except (ValueError, TypeError):
        return False
    name_ok = hmac.compare_digest(username.encode("utf-8"), record["username"].encode("utf-8"))
    return hmac.compare_digest(candidate, record["hash"]) and name_ok and bool(password)


def reset(path: Path = ACCOUNT_PATH) -> bool:
    """Delete the account so the next visit asks to create one. True if there was one."""
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    return True


# ------------------------------------------------------------------------------- the first-run link
# The link for creating the account is printed in the terminal that started the server. Started in the
# background (Docker), that terminal is a log nobody is looking at, so the running server also leaves
# the link in a file only the owner can read, next to the account. `sastrike ui link` prints it.


def first_run_link_path(path: Path = ACCOUNT_PATH) -> Path:
    return path.with_name("first-run-link")


def save_first_run_link(link: str, path: Path = ACCOUNT_PATH) -> None:
    target = first_run_link_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    # O_NOFOLLOW: a planted symlink is not written through.
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(link + "\n")
    os.chmod(target, 0o600)


def read_first_run_link(path: Path = ACCOUNT_PATH) -> str | None:
    try:
        link = first_run_link_path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return link or None


def clear_first_run_link(path: Path = ACCOUNT_PATH) -> None:
    first_run_link_path(path).unlink(missing_ok=True)


class Sessions:
    """Signed-in browser sessions, in memory only."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._expires: dict[str, float] = {}

    def create(self) -> str:
        sid = secrets.token_urlsafe(32)
        self._expires[sid] = self._clock() + SESSION_SECONDS
        return sid

    def valid(self, sid: str | None) -> bool:
        if not sid:
            return False
        expires = self._expires.get(sid)
        if expires is None:
            return False
        if self._clock() >= expires:
            del self._expires[sid]
            return False
        return True

    def drop(self, sid: str | None) -> None:
        if sid:
            self._expires.pop(sid, None)

    def drop_all(self) -> None:
        self._expires.clear()


class LoginThrottle:
    """After `MAX_FAILURES` wrong passwords in a row, refuse sign-in for `LOCKOUT_SECONDS`. One counter
    for the whole server is enough: there is one account and one machine."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._failures = 0
        self._locked_until = 0.0

    def allowed(self) -> bool:
        return self._clock() >= self._locked_until

    def start_attempt(self) -> bool:
        """Call before checking a password. Counts the attempt up front, so guesses sent at the same
        moment cannot all get past the limit while the first one is still being hashed. A correct
        password calls `succeeded()`, which clears the count."""
        if not self.allowed():
            return False
        self.failed()
        return True

    def failed(self) -> None:
        self._failures += 1
        if self._failures >= MAX_FAILURES:
            self._locked_until = self._clock() + LOCKOUT_SECONDS
            self._failures = 0

    def succeeded(self) -> None:
        self._failures = 0
        self._locked_until = 0.0
