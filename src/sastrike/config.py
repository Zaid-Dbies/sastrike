"""Config loading. YAML for behaviour (config/*.yaml), environment for secrets (.env / shell).
No secret is ever read from YAML; no behaviour is ever hardcoded that belongs in YAML."""

from __future__ import annotations

import math
import os
from datetime import datetime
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
    # Multiplies every estimate. 1.0: nothing is added on top of what was calculated.
    estimator_safety_factor: float = 1.0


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


# The agent that re-checks every finding. It can be given a model of its own (see `for_provider`).
AUDITOR_AGENT = "auditor"
# A price typed by the user, in USD per million tokens. Far above any real price; it only keeps a
# slip of the finger (or a pasted total) from turning into a budget that stops at once or never.
MAX_CUSTOM_PRICE = 10_000.0


class PriceEntry(BaseModel):
    input: float
    cached_input: float
    output: float
    # Providers that charge extra to put text in the cache (Claude). None: billed as ordinary input.
    cache_write: float | None = None


class EstimatorPass(BaseModel):
    input_multiplier: float
    output_ratio: float


class EstimatorConfig(BaseModel):
    passes: dict[str, EstimatorPass]
    fixed_overhead_tokens: int = 6000


class AgentModelEntry(BaseModel):
    provider: str
    model: str
    # How strong a model this agent needs (strong | mid | small | tiny). Used to pick the model when
    # a provider other than the one written above is chosen (see `providers:` in models.yaml).
    tier: str | None = None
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
    # provider name -> {tier: model}: the models used when that provider is chosen.
    providers: dict[str, dict[str, str]] = Field(default_factory=dict)
    # Where the price of each model in use is from: "yours" (typed in Setup), "published" (the
    # service's own price list) or "list" (`prices` in models.yaml). Filled by `for_provider`; a model
    # that is not named here is from the list.
    price_sources: dict[str, str] = Field(default_factory=dict)
    # When the service's price list was read (None: no published price is in use).
    published_at: datetime | None = None
    # Why the service's own price list could not be read, when it could not ("" otherwise).
    price_list_problem: str = ""
    # Set by `for_provider`: the same sentence as `price_problem()`, or "".
    price_note: str = ""
    reasoning_model_prefixes: list[str] = Field(default_factory=list)
    temperature_unsupported_prefixes: list[str] = Field(default_factory=list)
    estimator: EstimatorConfig

    def for_provider(
        self,
        provider: str | None,
        model: str | None,
        *,
        auditor_model: str | None = None,
        prices: dict[str, PriceEntry] | None = None,
        published: dict[str, PriceEntry] | None = None,
        published_at: datetime | None = None,
        published_problem: str = "",
    ) -> ModelsConfig:
        """This config with every agent pointed at `provider`. `model`, when given, is used for every
        agent; otherwise each agent gets the provider's model for its tier. A provider with no model
        list and no `model` gets a placeholder (see `model_problem`), so a half-finished setup can
        still be opened and fixed. `auditor_model`, when given, is used for the Auditor alone: the
        step that re-checks every finding may run on another model than the one that finds them.

        `prices` are the user's own prices by model name. For a model in use they win over
        `published` (the prices the service itself publishes, read at `published_at`), which win over
        the list in models.yaml: the same model can cost something else through another service.

        A model with no price from any of the three gets none. Nothing is made up for it:
        `price_problem()` says what is missing, and no scan is estimated or started until it is given.
        `published_problem` is why the service's list could not be read, when it could not: a model
        may be missing a price only for that reason, and the message has to say so."""
        from sastrike.router.providers import DEFAULT_PROVIDER, MODEL_NOT_SET, get_provider

        name = get_provider(provider).name
        model = (model or "").strip() or None
        auditor_model = (auditor_model or "").strip() or None
        if name == DEFAULT_PROVIDER and model is None and auditor_model is None and not prices:
            return self
        tiers = self.providers.get(name, {})
        agents: dict[str, AgentModelEntry] = {}
        for agent, entry in self.agents.items():
            if model is not None:
                chosen = model
            elif name == DEFAULT_PROVIDER:
                chosen = entry.model
            else:
                chosen = tiers.get(entry.tier or "", "") or MODEL_NOT_SET
            if agent == AUDITOR_AGENT and auditor_model is not None:
                chosen = auditor_model
            agents[agent] = entry.model_copy(update={"provider": name, "model": chosen})

        in_use = {e.model for e in agents.values()} - {MODEL_NOT_SET}
        table = dict(self.prices)
        sources: dict[str, str] = {}
        for origin, given in (("published", published or {}), ("yours", prices or {})):
            for chosen in in_use & set(given):
                table[chosen] = given[chosen]
                sources[chosen] = origin
        used_published = "published" in sources.values()
        chosen_cfg = self.model_copy(
            update={
                "agents": agents,
                "prices": table,
                "price_sources": sources,
                "published_at": published_at if used_published else None,
                "price_list_problem": published_problem,
            }
        )
        return chosen_cfg.model_copy(update={"price_note": chosen_cfg.price_problem() or ""})

    def unpriced_models(self, *, no_audit: bool = False) -> list[str]:
        """The models in use that have no price: not typed by the user, not published by the
        service, and not in the list. `no_audit`: for a scan that skips the Auditor, whose model is
        then not in use."""
        from sastrike.router.pricing import UnknownModelPrice
        from sastrike.router.providers import MODEL_NOT_SET

        in_use = {e.model for agent, e in self.agents.items() if not (no_audit and agent == AUDITOR_AGENT)}
        missing: list[str] = []
        for model in sorted(in_use - {MODEL_NOT_SET}):
            try:
                self.price_of(model)
            except UnknownModelPrice:
                missing.append(model)
        return missing

    def price_of(self, model: str) -> PriceEntry:
        """The price of `model`; raises UnknownModelPrice when it has none. A price given for one
        model by name (typed by the user, or published by the service: the keys of `price_sources`)
        is that model's alone. A price of the list in models.yaml also covers the names that start
        with its key ("gpt-5.5" prices "gpt-5.5-2026-01-01")."""
        from sastrike.router.pricing import price_for

        return price_for(model, self.prices, exact_only=self.price_sources)

    def price_problem(self, *, no_audit: bool = False) -> str | None:
        """Why no real cost can be shown with this config, as a sentence; None when every model in
        use has a price. `no_audit` as in `unpriced_models`."""
        from sastrike.router.pricing import (
            AUDITOR_PRICE_SETTINGS,
            MAIN_PRICE_SETTINGS,
            missing_price_message,
        )

        missing = self.unpriced_models(no_audit=no_audit)
        if not missing:
            return None
        # Which settings hold the missing price: the Auditor's model, when it is a model of its own,
        # has its own. Naming the main ones for it would have the user replace a price that is right.
        others = {e.model for agent, e in self.agents.items() if agent != AUDITOR_AGENT}
        auditor = self.agents.get(AUDITOR_AGENT)
        settings: tuple[str, ...] = ()
        if any(model in others for model in missing):
            settings += MAIN_PRICE_SETTINGS
        if auditor is not None and auditor.model in missing and auditor.model not in others:
            settings += AUDITOR_PRICE_SETTINGS
        message = missing_price_message(missing, settings or MAIN_PRICE_SETTINGS)
        return f"{self.price_list_problem} {message}" if self.price_list_problem else message

    def price_source(self, model: str) -> str:
        return self.price_sources.get(model, "list")

    def model_problem(self) -> str | None:
        """Why no model call can be made with this config, as a sentence; None when it is usable."""
        from sastrike.router.providers import MODEL_NOT_SET, PROVIDERS

        waiting = sorted({e.provider for e in self.agents.values() if e.model == MODEL_NOT_SET})
        if not waiting:
            return None
        label = PROVIDERS[waiting[0]].label if waiting[0] in PROVIDERS else waiting[0]
        return f"{label} needs a model name. Add one in Setup (or set SASTRIKE_MODEL)."

    def is_reasoning(self, model: str) -> bool:
        return any(model.startswith(p) for p in self.reasoning_model_prefixes)

    def supports_temperature(self, model: str) -> bool:
        """False for a model known to refuse the `temperature` setting. The list is matched against
        the name as written and against the name without its vendor ("openai/gpt-5.5", as a
        reseller such as OpenRouter writes it, is the same model as "gpt-5.5")."""
        names = (model, model.rsplit("/", 1)[-1])
        return not any(name.startswith(p) for name in names for p in self.temperature_unsupported_prefixes)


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
    # Which provider the AI steps use (router/providers.py), and optionally one model for every step.
    sastrike_provider: str | None = None
    sastrike_model: str | None = None
    # One model for the Auditor alone (the step that re-checks findings). Empty: like the other steps.
    sastrike_auditor_model: str | None = None
    # Your own price for SASTRIKE_MODEL / SASTRIKE_AUDITOR_MODEL, in USD per million tokens, for a
    # model Sastrike has no price for (or that costs something else where you buy it). Kept as text
    # so that a slip in `.env` is ignored instead of stopping Sastrike from starting.
    sastrike_price_input: str | None = None
    sastrike_price_output: str | None = None
    sastrike_price_cached_input: str | None = None
    sastrike_auditor_price_input: str | None = None
    sastrike_auditor_price_output: str | None = None
    sastrike_auditor_price_cached_input: str | None = None
    anthropic_api_key: str | None = None
    gemini_api_key: str | None = None
    openrouter_api_key: str | None = None
    groq_api_key: str | None = None
    deepseek_api_key: str | None = None
    mistral_api_key: str | None = None
    xai_api_key: str | None = None
    sastrike_budget_usd: float | None = None
    sastrike_dashboard_port: int | None = None
    sastrike_config_dir: str | None = None
    sastrike_live_dir: str | None = None

    def provider_name(self) -> str:
        """The chosen provider. A name Sastrike does not know counts as the default, so a typo in
        `.env` cannot stop the app from starting; Setup shows which provider is in use."""
        from sastrike.router.providers import DEFAULT_PROVIDER, canonical_name

        return canonical_name(self.sastrike_provider) or DEFAULT_PROVIDER

    def provider_note(self) -> str:
        """A sentence for Setup when SASTRIKE_PROVIDER holds a name Sastrike does not know, else ""."""
        from sastrike.router.providers import DEFAULT_PROVIDER, PROVIDERS, canonical_name

        raw = (self.sastrike_provider or "").strip()
        if not raw or canonical_name(raw):
            return ""
        return (
            f"SASTRIKE_PROVIDER is set to {raw[:40]!r}, which Sastrike does not know, so "
            f"{PROVIDERS[DEFAULT_PROVIDER].label} is used. Known names: {', '.join(PROVIDERS)}."
        )

    def custom_prices(self) -> dict[str, PriceEntry]:
        """The user's own prices by model name. A price counts only when it names both what a
        million tokens cost going in and coming out, and when the model it is for is named too."""
        named = (
            (self.sastrike_model, self.sastrike_price_input, self.sastrike_price_output, self.sastrike_price_cached_input),
            (
                self.sastrike_auditor_model,
                self.sastrike_auditor_price_input,
                self.sastrike_auditor_price_output,
                self.sastrike_auditor_price_cached_input,
            ),
        )
        out: dict[str, PriceEntry] = {}
        for model, price_in, price_out, cached in named:
            name = (model or "").strip()
            price = custom_price(price_in, price_out, cached)
            if name and price is not None:
                out[name] = price
        return out

    def chosen_models(self, raw: ModelsConfig) -> ModelsConfig:
        """`raw` (models.yaml as written) with this choice of provider, models and prices applied."""
        from sastrike.router import published_prices

        published = published_prices.load(self.provider_name())
        return raw.for_provider(
            self.provider_name(),
            self.sastrike_model,
            auditor_model=self.sastrike_auditor_model,
            prices=self.custom_prices(),
            published=published.prices,
            published_at=published.fetched_at,
            published_problem=published_prices.read_problem(self.provider_name()),
        )

    def api_key_for(self, provider: str | None = None) -> str | None:
        from sastrike.router.providers import get_provider

        key_env = get_provider(provider or self.provider_name()).key_env
        value = getattr(self, key_env.lower(), None)
        return value.strip() or None if isinstance(value, str) else None

    def base_url_for(self, provider: str | None = None) -> str | None:
        """The address requests go to, or None for the provider library's own default. Only OpenAI
        and "custom" read OPENAI_BASE_URL; a named provider always uses its own address."""
        from sastrike.router.providers import get_provider

        info = get_provider(provider or self.provider_name())
        if info.base_url:
            return info.base_url
        return self.openai_base_url if info.key_env == "OPENAI_API_KEY" else None

    def has_model_key(self) -> bool:
        return bool(self.api_key_for())


def price_number(value: object) -> float | None:
    """A price as a number, or None when it is empty or not a usable price."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(str(value).strip())
    except ValueError:
        return None
    return number if math.isfinite(number) and 0 <= number <= MAX_CUSTOM_PRICE else None


def custom_price(price_in: object, price_out: object, cached: object = None) -> PriceEntry | None:
    """A price from what the user gave, or None unless both the input and the output price are
    usable. With no cached price, cached text is counted at the full input price: the careful side."""
    number_in, number_out = price_number(price_in), price_number(price_out)
    if number_in is None or number_out is None:
        return None
    number_cached = price_number(cached)
    return PriceEntry(input=number_in, cached_input=number_in if number_cached is None else number_cached, output=number_out)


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


def load_models_config(config_dir: Path | None = None) -> ModelsConfig:
    """models.yaml exactly as written, before any provider choice is applied to it."""
    cdir = Path(config_dir or os.environ.get("SASTRIKE_CONFIG_DIR") or DEFAULT_CONFIG_DIR)
    raw = _read_yaml(cdir / "models.yaml")
    if isinstance(raw, dict) and "fallback_price" in raw:
        # An own copy of the config from before prices had to be real. Loading it silently would
        # leave its owner thinking that stand-in price still applies.
        get_logger(__name__).warning(
            "config.fallback_price_ignored",
            file=str(cdir / "models.yaml"),
            detail="fallback_price is no longer used: a model with no price needs one typed in Setup",
        )
    return ModelsConfig.model_validate(raw)


def load_config(config_dir: Path | None = None) -> tuple[SastrikeConfig, ModelsConfig, Settings]:
    settings = load_settings()
    cdir = Path(config_dir or settings.sastrike_config_dir or os.environ.get("SASTRIKE_CONFIG_DIR") or DEFAULT_CONFIG_DIR)
    cfg = SastrikeConfig.model_validate(_read_yaml(cdir / "sastrike.yaml"))
    models = settings.chosen_models(load_models_config(cdir))
    if settings.sastrike_dashboard_port:
        cfg.dashboard.port = settings.sastrike_dashboard_port
    if settings.sastrike_budget_usd:
        cfg.budget.default_usd = settings.sastrike_budget_usd
    if settings.sastrike_live_dir:
        cfg.live.live_dir = settings.sastrike_live_dir
    return cfg, models, settings
