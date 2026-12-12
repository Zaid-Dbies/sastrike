from __future__ import annotations

import hashlib

import pytest

from sastrike.engine.opengrep import install as install_mod
from sastrike.engine.opengrep.install import InstallError, discover_language_dirs, ensure_binary


def test_ensure_binary_uses_real_pinned_cache():
    """Not mocked: exercises the actual cached-and-verified binary this session downloaded, proving the
    hash check + cache path works end to end. Skips if offline installs were never possible here."""
    try:
        path = ensure_binary()
    except InstallError as exc:
        pytest.skip(f"opengrep binary unavailable in this environment: {exc}")
    assert path.exists()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert digest == install_mod.OPENGREP_SHA256


def test_ensure_binary_accepts_valid_cached_file(tmp_path, monkeypatch):
    fake = tmp_path / f"opengrep-{install_mod.OPENGREP_VERSION}"
    fake.write_bytes(b"pretend-binary-contents")
    digest = hashlib.sha256(fake.read_bytes()).hexdigest()

    monkeypatch.setattr(install_mod, "BIN_DIR", tmp_path)
    monkeypatch.setattr(install_mod, "OPENGREP_SHA256", digest)

    result = ensure_binary()
    assert result == fake


def test_ensure_binary_rejects_hash_mismatch_and_does_not_reuse_bad_cache(tmp_path, monkeypatch):
    fake = tmp_path / f"opengrep-{install_mod.OPENGREP_VERSION}"
    fake.write_bytes(b"corrupted")

    monkeypatch.setattr(install_mod, "BIN_DIR", tmp_path)
    monkeypatch.setattr(install_mod, "OPENGREP_SHA256", "0" * 64)  # will never match "corrupted"

    def _boom(*a, **k):
        raise OSError("no network in this test")

    monkeypatch.setattr("urllib.request.urlopen", _boom)

    with pytest.raises(InstallError):
        ensure_binary()
    # the bad cached file must have been evicted, never silently reused
    assert not fake.exists()


def test_discover_language_dirs_top_level(tmp_path):
    for name in ("php", "python", "javascript", "typescript"):
        (tmp_path / name).mkdir()
    found = discover_language_dirs(tmp_path)
    assert set(found) == {"php", "python", "javascript", "typescript"}
    assert found["php"] == tmp_path / "php"


def test_discover_language_dirs_falls_back_when_layout_changes(tmp_path):
    # simulate an upstream reorg: language dirs nested under langs/ instead of the repo root
    nested = tmp_path / "langs"
    nested.mkdir()
    for name in ("php", "python"):
        (nested / name).mkdir()
    found = discover_language_dirs(tmp_path)
    assert found.get("php") == nested / "php"
    assert found.get("python") == nested / "python"
    assert "javascript" not in found  # genuinely absent — must not fabricate a path


def test_discover_language_dirs_real_clone_if_present():
    repo = install_mod.RULES_DIR / "opengrep-rules"
    if not repo.exists():
        pytest.skip("opengrep-rules not cloned in this environment")
    found = discover_language_dirs(repo)
    assert set(found) == {"php", "python", "javascript", "typescript"}
