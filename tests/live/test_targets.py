import pytest

from sastrike.config import SastrikeConfig, LiveConfig
from sastrike.live.targets import (
    LiveTarget,
    LoginRecipe,
    add_target,
    get_target,
    load_targets,
)


def _cfg(tmp_path) -> SastrikeConfig:
    return SastrikeConfig.model_construct(live=LiveConfig(live_dir=str(tmp_path / "live")))


def test_add_and_load_roundtrip(tmp_path):
    cfg = _cfg(tmp_path)
    t = LiveTarget(name="juice", url="http://127.0.0.1:3000", kind="local")
    add_target(cfg, t)
    loaded = load_targets(cfg)
    assert loaded["juice"].url == "http://127.0.0.1:3000"
    assert get_target(cfg, "juice").kind == "local"


def test_login_recipe_persists(tmp_path):
    cfg = _cfg(tmp_path)
    t = LiveTarget(name="lab", url="http://127.0.0.1:8000", kind="local",
                   login=LoginRecipe(login_url="http://127.0.0.1:8000/login",
                                     success_redirect="/dashboard"))
    add_target(cfg, t)
    assert get_target(cfg, "lab").login.success_redirect == "/dashboard"


def test_missing_target_raises_keyerror(tmp_path):
    with pytest.raises(KeyError):
        get_target(_cfg(tmp_path), "nope")
