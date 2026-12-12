from __future__ import annotations

from pathlib import Path

from sastrike.contracts.index import Stack
from sastrike.engine.registry import build_adapters, load_engines_config

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"


def test_load_engines_config_reads_real_file():
    cfg = load_engines_config(CONFIG_DIR)
    assert "engines" in cfg
    assert cfg["engines"]["opengrep"]["enabled"] is True
    assert cfg["engines"]["sca"]["osv"]["offline"] is False
    assert cfg["docker"]["php_image"]
    assert cfg["slices"]["max_tokens"] == 60000


def test_load_engines_config_missing_file_returns_empty(tmp_path):
    cfg = load_engines_config(tmp_path)
    assert cfg == {"engines": {}, "docker": {}, "slices": {}}


def test_build_adapters_always_includes_importable_opengrep_and_sca():
    cfg = load_engines_config(CONFIG_DIR)
    adapters = build_adapters(cfg, stacks_present={Stack.PHP_LARAVEL})
    names = {a.name for a in adapters}
    assert "opengrep" in names
    assert "sca" in names


def test_build_adapters_skips_disabled_engine():
    cfg = {"engines": {"opengrep": {"enabled": False}, "sca": {"enabled": True}}}
    adapters = build_adapters(cfg, stacks_present=set())
    names = {a.name for a in adapters}
    assert "opengrep" not in names
    assert "sca" in names


def test_build_adapters_skips_stack_irrelevant_engines():
    # Whether or not php_parser is importable here, it must be excluded for a pure-python
    # stack set even before the import is attempted (the log line differs) — either way it's absent.
    cfg = {"engines": {"php_parser": {"enabled": True}, "sca": {"enabled": True}}}
    adapters = build_adapters(cfg, stacks_present={Stack.PYTHON_FLASK})
    names = {a.name for a in adapters}
    assert "php_parser" not in names
    assert "sca" in names


def test_build_adapters_skips_unconfigured_engine():
    cfg = {"engines": {"sca": {"enabled": True}}}
    adapters = build_adapters(cfg, stacks_present=set())
    names = {a.name for a in adapters}
    assert "opengrep" not in names  # not present in the config dict at all
    assert "sca" in names


def test_build_adapters_never_raises_on_import_error():
    cfg = {"engines": {"php_parser": {"enabled": True}, "psalm": {"enabled": True}}}
    # Whether or not the php_parser/psalm modules import cleanly — must not raise, must skip.
    adapters = build_adapters(cfg, stacks_present={Stack.PHP_LARAVEL})
    assert isinstance(adapters, list)
