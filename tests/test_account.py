"""The single local account: hashed on disk, never stored in the clear, one registration only."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from sastrike.dashboard import account as acct

USER = "tester"
PASSWORD = "correct horse battery"


def test_register_writes_0600_file_with_hash_not_password(tmp_path: Path) -> None:
    path = tmp_path / "home" / "account.json"
    acct.register(USER, PASSWORD, path)
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    assert PASSWORD not in text
    assert data["username"] == USER and data["n"] == 32768 and data["r"] == 8 and data["p"] == 1
    assert len(bytes.fromhex(data["salt"])) == 16 and len(bytes.fromhex(data["hash"])) == 32
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert acct.exists(path)


def test_two_registrations_of_the_same_password_get_different_salts(tmp_path: Path) -> None:
    acct.register(USER, PASSWORD, tmp_path / "a.json")
    acct.register(USER, PASSWORD, tmp_path / "b.json")
    a, b = (json.loads((tmp_path / n).read_text()) for n in ("a.json", "b.json"))
    assert a["salt"] != b["salt"] and a["hash"] != b["hash"]


def test_register_twice_raises_exists_and_keeps_the_first(tmp_path: Path) -> None:
    path = tmp_path / "account.json"
    acct.register(USER, PASSWORD, path)
    with pytest.raises(acct.AccountExistsError):
        acct.register("someone", "another long password", path)
    assert acct.verify(USER, PASSWORD, path)


@pytest.mark.parametrize("username", ["ab", "a" * 33, "has space", "semi;colon", "", "new\nline"])
def test_bad_usernames_rejected(tmp_path: Path, username: str) -> None:
    with pytest.raises(acct.AccountError):
        acct.register(username, PASSWORD, tmp_path / "account.json")
    assert not acct.exists(tmp_path / "account.json")


@pytest.mark.parametrize("password", ["short", "x" * 9, "x" * 11, "x" * 201])
def test_bad_passwords_rejected(tmp_path: Path, password: str) -> None:
    with pytest.raises(acct.AccountError):
        acct.register(USER, password, tmp_path / "account.json")
    assert not acct.exists(tmp_path / "account.json")


def test_verify_true_for_right_false_for_wrong_password_and_wrong_user(tmp_path: Path) -> None:
    path = tmp_path / "account.json"
    acct.register(USER, PASSWORD, path)
    assert acct.verify(USER, PASSWORD, path) is True
    assert acct.verify(USER, PASSWORD + "x", path) is False
    assert acct.verify("other", PASSWORD, path) is False
    assert acct.verify(USER, "", path) is False


def test_verify_false_and_no_crash_when_file_missing_or_corrupt(tmp_path: Path) -> None:
    path = tmp_path / "account.json"
    assert acct.verify(USER, PASSWORD, path) is False
    path.write_text("{not json", encoding="utf-8")
    assert acct.verify(USER, PASSWORD, path) is False
    path.write_text(json.dumps({"username": USER}), encoding="utf-8")
    assert acct.verify(USER, PASSWORD, path) is False


def test_reset_removes_the_account(tmp_path: Path) -> None:
    path = tmp_path / "account.json"
    assert acct.reset(path) is False
    acct.register(USER, PASSWORD, path)
    assert acct.reset(path) is True and not acct.exists(path)


def test_sessions_are_random_valid_then_expire_after_12_hours() -> None:
    now = [1000.0]
    sessions = acct.Sessions(clock=lambda: now[0])
    sid, other = sessions.create(), sessions.create()
    assert sid != other and len(sid) >= 32
    assert sessions.valid(sid) and not sessions.valid("nope") and not sessions.valid(None)
    now[0] += 12 * 3600 - 1
    assert sessions.valid(sid)
    now[0] += 2
    assert not sessions.valid(sid)


def test_dropped_session_is_no_longer_valid() -> None:
    sessions = acct.Sessions()
    sid = sessions.create()
    sessions.drop(sid)
    assert not sessions.valid(sid)


def test_throttle_blocks_after_5_failures_for_60_seconds() -> None:
    now = [0.0]
    throttle = acct.LoginThrottle(clock=lambda: now[0])
    for _ in range(4):
        throttle.failed()
    assert throttle.allowed()
    throttle.failed()
    assert not throttle.allowed()
    now[0] += 59
    assert not throttle.allowed()
    now[0] += 2
    assert throttle.allowed()


def test_throttle_success_resets_the_count() -> None:
    throttle = acct.LoginThrottle(clock=lambda: 0.0)
    for _ in range(4):
        throttle.failed()
    throttle.succeeded()
    for _ in range(4):
        throttle.failed()
    assert throttle.allowed()


def test_password_must_be_at_least_12_characters(tmp_path: Path) -> None:
    assert acct.MIN_PASSWORD == 12
    with pytest.raises(acct.AccountError, match="12 to 200"):
        acct.register(USER, "x" * 11, tmp_path / "a.json")
    acct.register(USER, "x" * 12, tmp_path / "a.json")
    assert acct.verify(USER, "x" * 12, tmp_path / "a.json")
