import keyring
from keyring.backends.fail import Keyring as FailKeyring  # noqa: F401

from sastrike.live import secrets


class _MemoryKeyring:
    def __init__(self):
        self.store: dict[tuple[str, str], str] = {}

    def set_password(self, service, key, value):
        self.store[(service, key)] = value

    def get_password(self, service, key):
        return self.store.get((service, key))

    def delete_password(self, service, key):
        self.store.pop((service, key), None)


def test_set_get_delete(monkeypatch):
    mem = _MemoryKeyring()
    monkeypatch.setattr(keyring, "set_password", mem.set_password)
    monkeypatch.setattr(keyring, "get_password", mem.get_password)
    monkeypatch.setattr(keyring, "delete_password", mem.delete_password)

    assert secrets.get_password("juice", "user_a") is None
    secrets.set_password("juice", "user_a", "s3cret")
    assert secrets.get_password("juice", "user_a") == "s3cret"
    assert mem.store[(secrets.SERVICE, "juice:user_a")] == "s3cret"
    secrets.delete_password("juice", "user_a")
    assert secrets.get_password("juice", "user_a") is None
