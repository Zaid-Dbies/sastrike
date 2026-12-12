"""Test-account credentials for live targets, stored in the OS keyring (macOS Keychain), never in
files or logs. Keyed by "<target>:<label>" under the sastrike-live service."""
from __future__ import annotations

import keyring

SERVICE = "sastrike-live"


def _key(target: str, label: str) -> str:
    return f"{target}:{label}"


def set_password(target: str, label: str, password: str) -> None:
    keyring.set_password(SERVICE, _key(target, label), password)


def get_password(target: str, label: str) -> str | None:
    return keyring.get_password(SERVICE, _key(target, label))


def delete_password(target: str, label: str) -> None:
    keyring.delete_password(SERVICE, _key(target, label))
