"""Builds the list of engine adapters to run from `config/engines.yaml` + the stacks actually detected
in this target. Adapters are imported lazily by name so one track's engine landing (or not) never
breaks another's: an engine whose module can't be imported yet is logged and skipped, not fatal."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

import yaml

from sastrike.contracts.index import Stack
from sastrike.engine.base import EngineAdapter
from sastrike.logging import get_logger

log = get_logger(__name__)

# engine name -> "module.path:ClassName", imported lazily.
ENGINE_TABLE: dict[str, str] = {
    "treesitter": "sastrike.engine.treesitter.adapter:TreeSitterAdapter",
    "php_parser": "sastrike.engine.php.php_parser:PhpParserAdapter",
    "laravel": "sastrike.engine.php.laravel:LaravelAdapter",
    "blade": "sastrike.engine.php.blade:BladeAdapter",
    "psalm": "sastrike.engine.php.psalm:PsalmAdapter",
    "phpstan": "sastrike.engine.php.phpstan:PhpstanAdapter",
    "progpilot": "sastrike.engine.php.progpilot:ProgpilotAdapter",
    "python_ast": "sastrike.engine.python.ast_indexer:PythonAstIndexer",
    "bandit": "sastrike.engine.python.bandit:BanditScanner",
    "tsapi": "sastrike.engine.js.tsapi:TsApiIndexer",
    "opengrep": "sastrike.engine.opengrep.adapter:OpengrepAdapter",
    "sca": "sastrike.engine.sca.osv:OsvAdapter",
}

_PHP_STACKS = {Stack.PHP_LARAVEL, Stack.PHP_GENERIC}
_PYTHON_STACKS = {Stack.PYTHON_DJANGO, Stack.PYTHON_FLASK, Stack.PYTHON_GENERIC}
_JS_STACKS = {Stack.JS_REACT, Stack.JS_NODE, Stack.JS_GENERIC}

# engine name -> stacks it's relevant for; absent from this table (or mapped to None) = relevant for any
# stack (treesitter is a general indexer, opengrep/sca don't care about a single detected stack).
_STACK_RELEVANCE: dict[str, set[Stack] | None] = {
    "treesitter": None,
    "php_parser": _PHP_STACKS,
    "laravel": _PHP_STACKS,
    "blade": _PHP_STACKS,
    "psalm": _PHP_STACKS,
    "phpstan": _PHP_STACKS,
    "progpilot": _PHP_STACKS,
    "python_ast": _PYTHON_STACKS,
    "bandit": _PYTHON_STACKS,
    "tsapi": _JS_STACKS,
    "opengrep": None,
    "sca": None,
}


def load_engines_config(config_dir: Path) -> dict[str, Any]:
    path = Path(config_dir) / "engines.yaml"
    if not path.exists():
        return {"engines": {}, "docker": {}, "slices": {}}
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise TypeError(f"{path}: top level must be a mapping")
    return data


def build_adapters(engines_cfg: dict[str, Any], stacks_present: set[Stack]) -> list[EngineAdapter]:
    """One adapter instance per enabled+stack-relevant+importable engine, in `ENGINE_TABLE` order."""
    entries: dict[str, Any] = engines_cfg.get("engines", {}) or {}
    adapters: list[EngineAdapter] = []

    for name, target in ENGINE_TABLE.items():
        conf = entries.get(name)
        if conf is None:
            log.debug("registry.engine_not_configured", engine=name)
            continue
        if isinstance(conf, dict) and not conf.get("enabled", True):
            log.info("registry.engine_disabled", engine=name)
            continue

        relevant = _STACK_RELEVANCE.get(name)
        if relevant is not None and stacks_present and not (relevant & stacks_present):
            log.info("registry.engine_stack_irrelevant", engine=name, stacks_present=sorted(s.value for s in stacks_present))
            continue

        module_path, _, cls_name = target.partition(":")
        try:
            module = importlib.import_module(module_path)
            cls = getattr(module, cls_name)
        except (ImportError, AttributeError) as exc:
            log.warning("registry.engine_import_failed", engine=name, target=target, error=str(exc))
            continue

        try:
            adapter = cls()
        except Exception as exc:  # noqa: BLE001 - a broken adapter constructor must not kill the run
            log.warning("registry.engine_construct_failed", engine=name, error=str(exc))
            continue

        adapters.append(adapter)

    return adapters
