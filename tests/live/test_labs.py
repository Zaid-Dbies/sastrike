from sastrike.config import SastrikeConfig, LiveConfig
from sastrike.live.labs import LabRecipe, docker_run_args, lab_up
from sastrike.live.targets import load_targets


def _recipe() -> LabRecipe:
    return LabRecipe(name="juice", image="bkimminich/juice-shop@sha256:deadbeef",
                     container_port=3000, host_port=3000,
                     accounts={"user_a": "a@juice.test"})


def test_docker_run_binds_loopback_only():
    args = docker_run_args(_recipe())
    assert "127.0.0.1:3000:3000" in args
    assert "0.0.0.0" not in " ".join(args)
    assert "bkimminich/juice-shop@sha256:deadbeef" in args
    assert "--rm" in args and "-d" in args


def test_lab_up_registers_target_and_stores_password(tmp_path, monkeypatch):
    cfg = SastrikeConfig.model_construct(live=LiveConfig(live_dir=str(tmp_path / "live")))
    calls = []
    monkeypatch.setattr("sastrike.live.labs.subprocess.run",
                        lambda *a, **k: calls.append(a) or _ok())
    stored = {}
    monkeypatch.setattr("sastrike.live.secrets.set_password",
                        lambda t, l, p: stored.__setitem__((t, l), p))
    target = lab_up(cfg, _recipe())
    assert target.url == "http://127.0.0.1:3000"
    assert target.kind == "local"
    assert stored.get(("juice", "user_a"))
    assert load_targets(cfg)["juice"].url == "http://127.0.0.1:3000"


class _ok:
    returncode = 0
    stdout = b""
    stderr = b""
