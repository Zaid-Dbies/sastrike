"""The live-target registry, persisted to <live_path>/targets.yaml (git-ignored). Any target the
user adds may be tested; the real safety gate is the safe client's same-origin allow-list, not a
name/path denylist."""
from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from sastrike.config import SastrikeConfig


class LoginRecipe(BaseModel):
    login_url: str
    username_field: str = "email"
    password_field: str = "password"
    success_redirect: str | None = None
    success_cookie: str | None = None


class LiveTarget(BaseModel):
    name: str
    url: str
    kind: Literal["local", "staging", "production"]
    code_path: str | None = None
    login: LoginRecipe | None = None
    account_labels: list[str] = Field(default_factory=list)
    accounts: dict[str, str] = Field(default_factory=dict, description="label -> username mapping")


def _targets_file(cfg: SastrikeConfig) -> Path:
    return cfg.live_path() / "targets.yaml"


def load_targets(cfg: SastrikeConfig) -> dict[str, LiveTarget]:
    path = _targets_file(cfg)
    if not path.exists():
        return {}
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {name: LiveTarget.model_validate({"name": name, **data}) for name, data in raw.items()}


def save_targets(cfg: SastrikeConfig, targets: dict[str, LiveTarget]) -> None:
    path = _targets_file(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {t.name: t.model_dump(exclude={"name"}, exclude_none=True) for t in targets.values()}
    tmp = path.with_suffix(".yaml.tmp")
    tmp.write_text(yaml.safe_dump(body, sort_keys=True), encoding="utf-8")
    tmp.replace(path)


def add_target(cfg: SastrikeConfig, target: LiveTarget) -> None:
    targets = load_targets(cfg)
    targets[target.name] = target
    save_targets(cfg, targets)


def get_target(cfg: SastrikeConfig, name: str) -> LiveTarget:
    return load_targets(cfg)[name]  # KeyError if absent
