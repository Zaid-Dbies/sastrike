"""Start/stop the practice apps in Docker for live testing. Containers bind to 127.0.0.1 only and
run --rm (fresh each time), so nothing a test does persists. Passwords for seeded accounts are
random and stored only in the Keychain."""
from __future__ import annotations

import secrets as _pysecrets
import subprocess
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from sastrike.config import SastrikeConfig
from sastrike.live import secrets
from sastrike.live.targets import LiveTarget, LoginRecipe, add_target


class LabRecipe(BaseModel):
    name: str
    image: str
    container_port: int
    host_port: int
    env: dict[str, str] = Field(default_factory=dict)
    login: LoginRecipe | None = None
    accounts: dict[str, str] = Field(default_factory=dict)  # label -> username
    seed_cmd: list[str] | None = None


def load_labs(path: Path) -> dict[str, LabRecipe]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {n: LabRecipe.model_validate({"name": n, **d}) for n, d in raw.items()}


def _container_name(recipe: LabRecipe) -> str:
    return f"sastrike-lab-{recipe.name}"


def docker_run_args(recipe: LabRecipe) -> list[str]:
    args = ["docker", "run", "-d", "--rm", "--name", _container_name(recipe),
            "-p", f"127.0.0.1:{recipe.host_port}:{recipe.container_port}"]
    for k, v in recipe.env.items():
        args += ["-e", f"{k}={v}"]
    args.append(recipe.image)
    return args


def docker_stop_args(recipe: LabRecipe) -> list[str]:
    return ["docker", "stop", _container_name(recipe)]


def _secrets_token() -> str:
    return _pysecrets.token_urlsafe(16)


def lab_up(cfg: SastrikeConfig, recipe: LabRecipe, *, runner=None,
           password_gen=_secrets_token) -> LiveTarget:
    runner = runner if runner is not None else subprocess.run
    result = runner(docker_run_args(recipe), capture_output=True)
    if getattr(result, "returncode", 0) != 0:
        raise RuntimeError(f"docker run failed: {getattr(result, 'stderr', b'')!r}")
    for label in recipe.accounts:
        secrets.set_password(recipe.name, label, password_gen())
    target = LiveTarget(name=recipe.name, url=f"http://127.0.0.1:{recipe.host_port}",
                        kind="local", login=recipe.login, account_labels=list(recipe.accounts))
    add_target(cfg, target)
    return target


def lab_down(cfg: SastrikeConfig, recipe: LabRecipe, *, runner=None) -> None:
    runner = runner if runner is not None else subprocess.run
    runner(docker_stop_args(recipe), capture_output=True)
