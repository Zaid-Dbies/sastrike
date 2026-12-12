from pathlib import Path

from sastrike.config import SastrikeConfig, LiveConfig


def test_live_defaults():
    cfg = LiveConfig()
    assert cfg.live_dir == "live"
    assert cfg.max_requests_per_finding == 20
    assert cfg.requests_per_second == 2.0
    assert cfg.max_body_bytes == 64 * 1024


def test_live_path_is_relative_to_repo_root():
    cfg = SastrikeConfig.model_construct(live=LiveConfig(live_dir="live"))
    assert cfg.live_path().name == "live"
    assert cfg.live_path().is_absolute()


def test_live_path_absolute_passthrough(tmp_path):
    cfg = SastrikeConfig.model_construct(live=LiveConfig(live_dir=str(tmp_path / "L")))
    assert cfg.live_path() == Path(tmp_path / "L")
