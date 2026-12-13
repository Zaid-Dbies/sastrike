"""Config loading. YAML for behaviour (config/*.yaml), environment for secrets (.env / shell).
No secret is ever read from YAML; no behaviour is ever hardcoded that belongs in YAML."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from sastrike.contracts.index import ExclusionReason
from sastrike.logging import get_logger
from sastrike.router.base import AgentModelConfig

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_DIR = REPO_ROOT / "config"
# Where secrets and machine-local settings are read from: Sastrike's own .env only (it is where the web
# UI saves the API key, and it works from any folder). A .env in the current folder is deliberately NOT
# read: the current folder is often the project being scanned, and its .env could otherwise swap the
# API key or point OPENAI_BASE_URL at someone else's server.
ENV_FILES: tuple[str, ...] = (str(REPO_ROOT / ".env"),)


def data_root() -> Path:
    """Where Sastrike writes: scans, memory, uploads, the saved API key. Next to the code by default;
    `SASTRIKE_DATA_DIR` moves all of it to one folder (in a container, that folder is the volume)."""
    override = os.environ.get("SASTRIKE_DATA_DIR", "").strip()
    return Path(override).expanduser() if override else REPO_ROOT


def data_dir_is_set() -> bool:
    return bool(os.environ.get("SASTRIKE_DATA_DIR", "").strip())


def data_dir_problem() -> str | None:
    """Why the data folder cannot be used, as a sentence for the person starting Sastrike; None when it
    can (or when none is set). Checked before anything is read from it, so a folder the process cannot
    enter is explained instead of ending in a stack trace."""
    if not data_dir_is_set():
        return None
    root = data_root()
    try:
        root.mkdir(parents=True, exist_ok=True)
        usable = os.access(root, os.R_OK | os.W_OK | os.X_OK)
    except OSError:
        usable = False
    if usable:
        return None
    return (
        f"Sastrike cannot use its data folder {root}: permission denied. "
        "The folder must belong to the user Sastrike runs as (user 10001 in the Docker image), and every "
        "folder above it must be open to that user (a folder inside /root is not). "
        "Fix the folder's owner, or set SASTRIKE_DATA_DIR to a folder that user can write."
    )


def in_container() -> bool:
    """True inside the Sastrike Docker image, which sets `SASTRIKE_CONTAINER=1` itself."""
    return os.environ.get("SASTRIKE_CONTAINER", "") == "1"


def targets_path() -> Path:
    """Where uploaded projects are unpacked."""
    return data_root() / "targets"


def env_files() -> tuple[str, ...]:
    """The .env files settings are read from (see `ENV_FILES`); the data folder's own when one is set."""
    return (str(data_root() / ".env"),) if data_dir_is_set() else ENV_FILES


class BudgetConfig(BaseModel):
    default_usd: float = 10.0
    smoke_usd: float = 1.0
    research_center_usd_per_day: float = 5.0
    warn_at_fraction: float = 0.8
    estimator_safety_factor: float = 1.5


class ExcludeRule(BaseModel):
    pattern: str
    reason: ExclusionReason


class AnalysisSetConfig(BaseModel):
    exclude: list[ExcludeRule]
    secret_files: list[str]
    max_file_bytes: int = 400_000
    secret_scan_excluded_reasons: list[ExclusionReason] = Field(
        default_factory=lambda: [ExclusionReason.TESTS, ExclusionReason.LOCALE, ExclusionReason.GENERATED]
    )
    languages_by_extension: dict[str, list[str]]


class RedactionConfig(BaseModel):
    placeholder_format: str = "<REDACTED:{kind}:{digest}>"
    consent_file: str = "~/.sastrike/consent.json"


class DashboardConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8765


class KBConfig(BaseModel):
    hints_max_tokens: int = Field(default=800, ge=0)
    no_share_suggest: list[str] = Field(default_factory=list)


class LiveConfig(BaseModel):
    live_dir: str = "live"
    max_requests_per_finding: int = Field(default=20, ge=1)
    requests_per_second: float = Field(default=2.0, gt=0)
    request_timeout_s: float = Field(default=10.0, gt=0)
    max_body_bytes: int = Field(default=64 * 1024, ge=1)
    max_response_bytes: int = Field(default=5 * 1024 * 1024, ge=1)


class NotificationsConfig(BaseModel):
    macos: bool = True


SWARM_MAX_PARALLEL_CAP = 5  # hard cap: at most 5 concurrent SAST slices


class SastrikeConfig(BaseModel):
    budget: BudgetConfig
    analysis_set: AnalysisSetConfig
    redaction: RedactionConfig
    dashboard: DashboardConfig
    notifications: NotificationsConfig
    runs_dir: str = "runs"
    kb: KBConfig = Field(default_factory=KBConfig)
    kb_dir: str = "kb"
    shared_file_threshold: int = Field(
        default=3, ge=1, description="A file in more than this many slices is shared infrastructure"
    )
    live: LiveConfig = Field(default_factory=LiveConfig)
    swarm_max_parallel: int = Field(
        default=5,
        description="Max concurrent SAST slices (1 = serial, old behaviour); clamped to 1..5 (hard cap 5)",
    )

    @field_validator("swarm_max_parallel", mode="before")
    @classmethod
    def _clamp_swarm_max_parallel(cls, value: Any) -> Any:
        """A hand-edited sastrike.yaml outside 1..5 still loads: clamped, with a warning (0 would
        deadlock the slice semaphore; more than 5 is over the hard cap)."""
        if isinstance(value, bool) or not isinstance(value, int | str):
            return value  # let pydantic report the real type error
        try:
            n = int(value)
        except ValueError:
            return value
        clamped = min(max(n, 1), SWARM_MAX_PARALLEL_CAP)
        if clamped != n:
            get_logger(__name__).warning(
                "config.swarm_max_parallel_clamped", configured=n, used=clamped, allowed="1..5",
            )
        return clamped

    def runs_path(self) -> Path:
        p = Path(self.runs_dir)
        return p if p.is_absolute() else data_root() / p

    def kb_path(self) -> Path:
        p = Path(self.kb_dir)
        return p if p.is_absolute() else data_root() / p

    def live_path(self) -> Path:
        p = Path(self.live.live_dir)
        return p if p.is_absolute() else data_root() / p


class PriceEntry(BaseModel):
    input: float
    cached_input: float
    output: float


class EstimatorPass(BaseModel):
    input_multiplier: float
    output_ratio: float


class EstimatorConfig(BaseModel):
    passes: dict[str, EstimatorPass]
    fixed_overhead_tokens: int = 6000


class AgentModelEntry(BaseModel):
    provider: str
    model: str
    temperature: float | None = None
    reasoning_effort: str | None = None
    max_output_tokens: int = 8000
    extra: dict[str, Any] = Field(default_factory=dict)

    def to_agent_config(self) -> AgentModelConfig:
        return AgentModelConfig(
            provider=self.provider,
            model=self.model,
            temperature=self.temperature,
            reasoning_effort=self.reasoning_effort,
            max_output_tokens=self.max_output_tokens,
            extra=dict(self.extra),
        )


class ModelsConfig(BaseModel):
    agents: dict[str, AgentModelEntry]
    prices: dict[str, PriceEntry]
    reasoning_model_prefixes: list[str] = Field(default_factory=list)
    temperature_unsupported_prefixes: list[str] = Field(default_factory=list)
    estimator: EstimatorConfig

    def is_reasoning(self, model: str) -> bool:
        return any(model.startswith(p) for p in self.reasoning_model_prefixes)

    def supports_temperature(self, model: str) -> bool:
        return not any(model.startswith(p) for p in self.temperature_unsupported_prefixes)


class TargetOverride(BaseModel):
    budget_usd: float | None = None
    scan_mode: str = "auto"  # auto | full | incremental
    exclude: list[ExcludeRule] = Field(default_factory=list, description="Extra exclude rules for this target")


class TargetsConfig(BaseModel):
    targets: dict[str, TargetOverride] = Field(default_factory=dict)
    defaults: TargetOverride = Field(default_factory=TargetOverride)

    def for_target(self, name: str, root: str | None = None) -> TargetOverride:
        """Match by absolute path first, then by folder basename, else defaults."""
        if root and root in self.targets:
            return self.targets[root]
        return self.targets.get(name, self.defaults)


class Settings(BaseSettings):
    """Secrets and machine-local overrides. Loaded from the environment and an optional .env."""

    model_config = SettingsConfigDict(env_file=ENV_FILES, env_file_encoding="utf-8", extra="ignore")

    openai_api_key: str | None = None
    openai_base_url: str | None = None
    sastrike_budget_usd: float | None = None
    sastrike_dashboard_port: int | None = None
    sastrike_config_dir: str | None = None
    sastrike_live_dir: str | None = None


def load_settings() -> Settings:
    """Settings from the environment and the .env files named in `ENV_FILES` (read at call time)."""
    return Settings(_env_file=env_files())


def _read_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise TypeError(f"{path}: top level must be a mapping")
    return data


def load_targets_config(config_dir: Path | None = None) -> TargetsConfig:
    settings = load_settings()
    cdir = Path(config_dir or settings.sastrike_config_dir or os.environ.get("SASTRIKE_CONFIG_DIR") or DEFAULT_CONFIG_DIR)
    path = cdir / "targets.yaml"
    if not path.exists():
        return TargetsConfig()
    return TargetsConfig.model_validate(_read_yaml(path))


def load_config(config_dir: Path | None = None) -> tuple[SastrikeConfig, ModelsConfig, Settings]:
    settings = load_settings()
    cdir = Path(config_dir or settings.sastrike_config_dir or os.environ.get("SASTRIKE_CONFIG_DIR") or DEFAULT_CONFIG_DIR)
    cfg = SastrikeConfig.model_validate(_read_yaml(cdir / "sastrike.yaml"))
    models = ModelsConfig.model_validate(_read_yaml(cdir / "models.yaml"))
    if settings.sastrike_dashboard_port:
        cfg.dashboard.port = settings.sastrike_dashboard_port
    if settings.sastrike_budget_usd:
        cfg.budget.default_usd = settings.sastrike_budget_usd
    if settings.sastrike_live_dir:
        cfg.live.live_dir = settings.sastrike_live_dir
    return cfg, models, settings
