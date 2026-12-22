"""Shared pytest config: auto-skip `@pytest.mark.docker` tests when no Docker daemon is reachable.

Testing convention: Docker-requiring tests are marked `@pytest.mark.docker` and auto-skipped when
`docker info` fails. Kept minimal and additive so any test module can rely on the marker.
"""

from __future__ import annotations

import shutil
import subprocess

import pytest
from fake_secrets import render_fixture_templates

# Secret-shaped sample files are stored as templates; write the real files before anything collects.
render_fixture_templates()


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


_DOCKER_OK = _docker_available()


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if _DOCKER_OK:
        return
    skip_docker = pytest.mark.skip(reason="docker daemon not available")
    for item in items:
        if "docker" in item.keywords:
            item.add_marker(skip_docker)


@pytest.fixture(autouse=True)
def _no_ambient_openai_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """The repo's own `.env` carries a real OPENAI_API_KEY for `uv run sastrike scan ...` runs a human
    drives directly. The real AI phases (ai-sast/audit/approval/report) are wired into
    orchestrator/loop.py's `execute()`, gated on `Settings().openai_api_key` -- without this fixture
    every pipeline integration test in this suite would pick that real key up via `.env` and could
    attempt a genuine network call, violating the "no network in tests" rule. Setting the
    env var to an empty string (rather than deleting it) beats pydantic-settings' dotenv fallback, so
    `Settings()` sees `openai_api_key == ""` (falsy) by default in every test. A test that wants a real
    value constructs its own `Settings(_env_file=None, openai_api_key="sk-test")` or monkeypatches
    `load_config`/the backend directly -- both already-established patterns in this suite -- which are
    unaffected by this fixture (explicit values always win over the environment)."""
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)


@pytest.fixture(autouse=True)
def _published_prices_in_tmp(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """Published prices (OpenRouter's list) are saved under the data folder, which is the repo itself
    by default: a list saved there by a real session would change what tests see. And no test may
    fetch one: the request is replaced by a failure, which the code treats as being offline. A test
    of the fetching itself passes its own `fetch`."""
    import httpx

    from sastrike.router import published_prices

    folder = tmp_path_factory.mktemp("published-prices")
    monkeypatch.setattr(published_prices, "cache_dir", lambda: folder)
    monkeypatch.setattr(published_prices, "_failed_at", {})
    monkeypatch.setattr(published_prices, "_read_problems", {})
    monkeypatch.setattr(published_prices, "_unsaved", {})

    async def no_network(url: str) -> dict:
        raise httpx.ConnectError(f"no network in tests: {url}")

    monkeypatch.setattr(published_prices, "fetch_json", no_network)


@pytest.fixture(autouse=True)
def _kb_dir_in_tmp(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """Project memory: `SastrikeConfig.kb_path()` resolves a RELATIVE `kb_dir` (the default `kb`)
    against the repo root, where the user's real, private verdicts live. No test may ever read or write
    that directory, so for every test a relative `kb_dir` resolves under a fresh per-test temp dir
    instead. A test that sets an absolute `kb_dir` (the established pattern) is unaffected."""
    from pathlib import Path

    from sastrike.config import SastrikeConfig

    base = tmp_path_factory.mktemp("kbroot")

    def _kb_path(self: SastrikeConfig) -> Path:
        p = Path(self.kb_dir)
        return p if p.is_absolute() else base / p

    monkeypatch.setattr(SastrikeConfig, "kb_path", _kb_path)


@pytest.fixture(autouse=True)
def _reset_prompt_overlay_cache() -> None:
    """`sastrike.agents.prompt_loader` caches active prompt overlays PER PROCESS
    (keyed by prompt name) so a scan's system prompt is byte-stable slice to slice -- see that module's
    docstring. Every test in this suite runs in the same process but gets its own isolated KB dir (see
    `_kb_dir_in_tmp` above); without also resetting this cache, whatever a prompt name resolved to in
    some EARLIER test (e.g. "sast.md" -> no overlays) would silently leak into every later test that
    reads the same name, regardless of that later test's own KB state. Reset before every test, exactly
    like the kb dir itself."""
    from sastrike.agents import prompt_loader

    prompt_loader.invalidate_prompt_overlays()


@pytest.fixture(autouse=True)
def _no_ansi_console(monkeypatch: pytest.MonkeyPatch) -> None:
    """Patch the module-level Rich console in cli.py with a no-color instance for every test.

    `console = Console()` in cli.py is created at import time when sys.stdout is a real TTY
    (pytest runs in a terminal), so its `is_terminal` flag is permanently True.  CliRunner
    replaces sys.stdout during each invocation, but that doesn't change the already-created
    Console's color settings — all console.print() calls still emit ANSI escape codes into
    the CliRunner buffer.  Monkeypatching with force_terminal=False disables ANSI output for
    the duration of each test while leaving production behavior unchanged."""
    from rich.console import Console as _Console

    import sastrike.cli as _cli

    monkeypatch.setattr(_cli, "console", _Console(force_terminal=False, highlight=False))


class RealNetworkInTest(AssertionError):
    """Raised when a test builds a research `SafeClient` without an explicit (mock) transport."""


@pytest.fixture(autouse=True)
def _no_real_network_safeclient(monkeypatch: pytest.MonkeyPatch) -> None:
    """The Research Center's `SafeClient` talks to real public APIs (OSV, NVD) unless it is
    given a transport. No test may ever do that, so for every test constructing a `SafeClient` WITHOUT
    an explicit transport fails loudly. Tests pass `SafeClient(transport=httpx.MockTransport(...))`
    (directly, or by monkeypatching `sastrike.research.run.SafeClient` with a factory that does)."""
    from sastrike.research import sources

    original_init = sources.SafeClient.__init__

    def _guarded_init(self, transport=None) -> None:  # type: ignore[no-untyped-def]
        if transport is None:
            raise RealNetworkInTest(
                "SafeClient() without a transport would reach the real network; pass "
                "transport=httpx.MockTransport(...) in tests"
            )
        original_init(self, transport=transport)

    monkeypatch.setattr(sources.SafeClient, "__init__", _guarded_init)


@pytest.fixture(autouse=True)
def _account_file_in_tmp(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """The web UI's account file defaults to the user's home directory. No test may read or create the
    real one, so every test gets a fresh, empty location instead."""
    monkeypatch.setenv("SASTRIKE_ACCOUNT_FILE", str(tmp_path_factory.mktemp("account") / "account.json"))
