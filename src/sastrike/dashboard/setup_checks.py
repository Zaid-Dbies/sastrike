"""What the Setup screen shows: is there an API key, are the scanner engines installed, is Docker up.

Read-only. The UI shows the command that fixes a missing piece; it never installs software itself.
"""

from __future__ import annotations

import importlib
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from sastrike.config import in_container
from sastrike.dashboard import keystore

INSTALL_HINT = "uv run sastrike engines install"


DOCKER_FIX = "Start Docker, then reload this page"
# With Docker Compose the PHP tools run in their own container, started by the same command.
CONTAINER_PHP_FIX = "docker compose up"
CONTAINER_PHP_DOWN = "The PHP tools container is not running."
_HOME_PATH = re.compile(r"/(?:Users|home)/[^/\s:]+")


def engine_row(name: str, ok: Any, detail: Any) -> dict:
    """One line of the Setup checklist. A raw tool error is turned into something short to read, and
    never carries a home-folder path (people paste this screen into bug reports)."""
    text = "" if detail is None else str(detail).strip()
    if ok:
        return {"name": name, "ok": True, "detail": "" if text.isdigit() else text[:160], "fix": ""}
    lowered = text.lower()
    if in_container():
        if (
            "not running" in lowered or "image not present" in lowered or "no such image" in lowered
            or "docker" in lowered or "daemon" in lowered or "cannot connect" in lowered
        ):
            return {"name": name, "ok": False, "detail": CONTAINER_PHP_DOWN, "fix": CONTAINER_PHP_FIX}
        return {"name": name, "ok": False, "detail": _HOME_PATH.sub("~", text)[:160], "fix": ""}
    if "image not present" in lowered or "no such image" in lowered:
        # Docker is fine; the tools image just has not been built on this machine yet.
        return {"name": name, "ok": False, "detail": "The PHP tools have not been installed yet.", "fix": INSTALL_HINT}
    if "daemon" in lowered or "cannot connect" in lowered or "docker not found" in lowered or "docker is not" in lowered:
        return {"name": name, "ok": False, "detail": "Needs Docker, which is not running.", "fix": DOCKER_FIX}
    return {"name": name, "ok": False, "detail": _HOME_PATH.sub("~", text)[:160], "fix": INSTALL_HINT}


def engine_states(cfg: Any) -> list[dict]:
    """One row per enabled engine: the same facts `sastrike engines status` prints."""
    from sastrike.config import DEFAULT_CONFIG_DIR, load_settings
    from sastrike.engine.registry import ENGINE_TABLE, load_engines_config

    settings = load_settings()
    config_dir = Path(settings.sastrike_config_dir) if settings.sastrike_config_dir else DEFAULT_CONFIG_DIR
    entries = load_engines_config(config_dir).get("engines", {})
    rows: list[dict] = []
    for name, target in ENGINE_TABLE.items():
        conf = entries.get(name)
        if conf is None or (isinstance(conf, dict) and not conf.get("enabled", True)):
            continue
        ok, detail = False, ""
        module_path, _, cls_name = target.partition(":")
        try:
            adapter = getattr(importlib.import_module(module_path), cls_name)()
            ok, detail = adapter.available()
        except Exception as exc:  # noqa: BLE001 - one broken engine must not break the page
            detail = f"could not be loaded: {type(exc).__name__}"
        rows.append(engine_row(name, ok, detail))
    return rows


def docker_state() -> dict:
    if in_container():
        from sastrike.engine.php import spool

        tools = spool.tools_spool()
        if tools is not None and tools.alive()[0]:
            return {"ok": True, "detail": "Not needed here: the PHP tools run in their own container."}
        return {"ok": False, "detail": f"{CONTAINER_PHP_DOWN} It is needed only for PHP projects. Start it with: {CONTAINER_PHP_FIX}"}
    if shutil.which("docker") is None:
        return {"ok": False, "detail": "Docker is not installed (needed only for PHP projects and live checks)"}
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return {"ok": False, "detail": "Docker did not answer"}
    if result.returncode != 0:
        return {"ok": False, "detail": "Docker is installed but not running"}
    return {"ok": True, "detail": "running"}


def model_choice(env_path: Path) -> dict:
    """Which provider and models are in use, and what the user can pick. Never contains a key."""
    from sastrike.config import Settings, load_models_config
    from sastrike.router.providers import PROVIDERS, TIERS, get_provider

    settings = Settings(_env_file=str(env_path))
    info = get_provider(settings.provider_name())
    raw = load_models_config(settings.sastrike_config_dir)
    models = settings.chosen_models(raw)
    options = [
        {
            "name": p.name,
            "label": p.label,
            "needs_model": p.needs_model,
            "key": keystore.key_source(env_path, p.key_env),
            "key_env": p.key_env,
            "host": p.host,
            # the models used when the model box is left empty, strongest first
            "models": list(dict.fromkeys(
                (raw.providers.get(p.name) or {}).values() if p.name != "openai"
                else [e.model for e in sorted(raw.agents.values(), key=lambda e: TIERS.index(e.tier) if e.tier in TIERS else len(TIERS))]
            )),
        }
        for p in PROVIDERS.values()
        if p.in_ui or p.name == info.name
    ]
    return {
        "provider": info.name,
        "provider_label": info.label,
        "key_env": info.key_env,
        "model": (settings.sastrike_model or "").strip(),
        # The step that re-checks every finding can run on a model of its own. "": like the others.
        "auditor_model": (settings.sastrike_auditor_model or "").strip(),
        "models_in_use": sorted({e.model for e in models.agents.values()}),
        "model_problem": models.model_problem() or "",
        # A model in use with no known price: a sentence saying what to do, else "". Blocks a scan.
        "price_problem": "" if models.model_problem() else models.price_problem() or "",
        # The same for a scan that skips the audit: the Auditor's model then needs no price.
        "price_problem_without_audit": "" if models.model_problem() else models.price_problem(no_audit=True) or "",
        "price_note": models.price_note,
        # When the service's own price list was read, as YYYY-MM-DD ("" when none is in use).
        "prices_read": models.published_at.date().isoformat() if models.published_at else "",
        # The user's own prices, as they typed them (None: none saved).
        "price": _saved_price(settings.sastrike_price_input, settings.sastrike_price_output, settings.sastrike_price_cached_input),
        "auditor_price": _saved_price(
            settings.sastrike_auditor_price_input, settings.sastrike_auditor_price_output, settings.sastrike_auditor_price_cached_input
        ),
        # What a million tokens are counted at for every model in use, and where that figure is from:
        # "yours" (typed in Setup), "published" (the service's own price list), "list" (Sastrike's
        # price list) or "none" (no price known: the figures are null and a scan asks for them).
        "prices_in_use": _prices_in_use(models),
        "auditor_model_locked": bool(os.environ.get(keystore.AUDITOR_MODEL_NAME, "").strip()),
        # set in the shell (or the container's environment): the web UI cannot change it
        "provider_locked": bool(os.environ.get(keystore.PROVIDER_NAME, "").strip()),
        "model_locked": bool(os.environ.get(keystore.MODEL_NAME, "").strip()),
        "provider_note": settings.provider_note(),
        "providers": options,
    }


def _saved_price(price_in: Any, price_out: Any, cached: Any) -> dict | None:
    from sastrike.config import custom_price, price_number

    if custom_price(price_in, price_out, cached) is None:
        return None
    return {"input": price_number(price_in), "output": price_number(price_out), "cached_input": price_number(cached)}


def _prices_in_use(models: Any) -> list[dict]:
    from sastrike.router.pricing import UnknownModelPrice
    from sastrike.router.providers import MODEL_NOT_SET

    rows: list[dict] = []
    for model in sorted({e.model for e in models.agents.values()} - {MODEL_NOT_SET}):
        try:
            price = models.price_of(model)
        except UnknownModelPrice:
            rows.append({"model": model, "input": None, "output": None, "cached_input": None, "source": "none"})
            continue
        rows.append({
            "model": model, "input": price.input, "output": price.output, "cached_input": price.cached_input,
            "source": models.price_source(model),
        })
    return rows


def setup_state(cfg: Any, env_path: Path | None = None) -> dict:
    """Never contains the key itself, only where it comes from."""
    env_path = env_path or keystore.default_env_path()
    choice = model_choice(env_path)
    key = keystore.key_source(env_path, choice["key_env"])
    engines = engine_states(cfg)
    # Can a PHP project be analysed properly right now? Everything PHP hangs off the PHP code reader.
    parser = next((e for e in engines if e["name"] == "php_parser"), None)
    php = {"ok": True, "detail": "", "fix": ""} if parser is None or parser["ok"] else {"ok": False, "detail": parser["detail"], "fix": parser["fix"]}
    return {
        "key": key,
        **choice,
        "engines": engines,
        "php": php,
        "docker": docker_state(),
        # Missing engines lower coverage but do not block a scan; a missing key, model or price does.
        "ready": key != "missing" and not choice["model_problem"] and not choice["price_problem"],
    }


async def ping_model() -> dict:
    """One tiny model call to prove the key works. Costs a fraction of a cent."""
    from pydantic import BaseModel, Field

    from sastrike.agents.boundary import BOUNDARY_CLAUSE
    from sastrike.cli import _throwaway_router
    from sastrike.config import load_config
    from sastrike.router.base import ChatMessage

    class PingResponse(BaseModel):
        ok: bool
        greeting: str = Field(max_length=200)

    cfg, models_cfg, settings = load_config()
    if not settings.has_model_key():
        return {"ok": False, "detail": "No API key is set."}
    if models_cfg.model_problem():
        return {"ok": False, "detail": models_cfg.model_problem()}
    if models_cfg.price_problem():
        return {"ok": False, "detail": models_cfg.price_problem()}
    router, _telemetry = _throwaway_router(cfg, models_cfg, settings, label="ping")
    try:
        await router.complete(
            agent="report",
            phase="ping",
            messages=[ChatMessage(role="system", content=f"{BOUNDARY_CLAUSE}\n\nReply with ok=true and a 5-word greeting")],
            response_model=PingResponse,
        )
    except Exception as exc:  # noqa: BLE001 - any provider/network failure is a "no" for the user
        from sastrike.redaction.redactor import redacted_reason

        return {"ok": False, "detail": f"The model check failed: {redacted_reason(exc, cfg.redaction)}"}
    return {"ok": True, "detail": "The key works."}
