from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel

from sastrike.agents.boundary import BOUNDARY_CLAUSE
from sastrike.config import (
    AgentModelEntry,
    EstimatorConfig,
    ModelsConfig,
    PriceEntry,
    Settings,
)
from sastrike.governor.budget import BudgetGovernor, BudgetPaused
from sastrike.governor.telemetry import Telemetry
from sastrike.orchestrator.bus import EventBus
from sastrike.router.base import ChatMessage, CompletionResult, Usage
from sastrike.router.openai_backend import ConfigError
from sastrike.router.router import ModelRouter


class Verdict(BaseModel):
    ok: bool



def _msgs() -> list[ChatMessage]:
    """Every request must carry BOUNDARY_CLAUSE in its system prompt (router contract)."""
    return [ChatMessage(role="system", content=BOUNDARY_CLAUSE), ChatMessage(role="user", content="hi")]

def _models_cfg(**agent_overrides) -> ModelsConfig:
    agents = {
        "sast": AgentModelEntry(provider="openai", model="gpt-5", temperature=0, max_output_tokens=1000),
        "report": AgentModelEntry(provider="openai", model="gpt-5-mini", max_output_tokens=500),
        "local-agent": AgentModelEntry(
            provider="local", model="llama-70b", max_output_tokens=500, extra={"base_url": "http://localhost:11434/v1"}
        ),
        "local-agent-no-url": AgentModelEntry(provider="local", model="llama-70b", max_output_tokens=500),
        "anthro": AgentModelEntry(provider="anthropic", model="claude-x", max_output_tokens=500),
    }
    agents.update(agent_overrides)
    return ModelsConfig(
        agents=agents,
        prices={
            "gpt-5": PriceEntry(input=1.25, cached_input=0.125, output=10.0),
            "gpt-5-mini": PriceEntry(input=0.25, cached_input=0.025, output=2.0),
        },
        reasoning_model_prefixes=["gpt-5"],
        temperature_unsupported_prefixes=["gpt-5"],
        estimator=EstimatorConfig(passes={}),
    )


def _settings(**kw) -> Settings:
    return Settings(_env_file=None, openai_api_key="sk-test", **kw)


def _bus(tmp_path: Path) -> EventBus:
    return EventBus(run_id="test-run", run_dir=tmp_path / "run")


def _governor(tmp_path: Path, budget=10.0, warn_at=0.8) -> BudgetGovernor:
    return BudgetGovernor(budget_usd=budget, warn_at=warn_at, bus=_bus(tmp_path), run_id="test-run")


def _telemetry(tmp_path: Path) -> Telemetry:
    return Telemetry(tmp_path / "run")


def test_config_for_missing_agent_raises_config_error(tmp_path):
    router = ModelRouter(_models_cfg(), _settings(), _telemetry(tmp_path), _governor(tmp_path))
    with pytest.raises(ConfigError):
        router.config_for("does-not-exist")


def test_anthropic_backend_needs_the_claude_key_not_the_openai_one(tmp_path):
    router = ModelRouter(_models_cfg(), _settings(), _telemetry(tmp_path), _governor(tmp_path))
    with pytest.raises(ConfigError, match="ANTHROPIC_API_KEY"):
        router._backend_for(router.config_for("anthro"))


def test_local_backend_requires_base_url(tmp_path):
    router = ModelRouter(_models_cfg(), _settings(openai_base_url=None), _telemetry(tmp_path), _governor(tmp_path))
    with pytest.raises(ConfigError, match="base_url"):
        router._backend_for(router.config_for("local-agent-no-url"))


def test_local_backend_builds_with_extra_base_url(tmp_path):
    router = ModelRouter(_models_cfg(), _settings(), _telemetry(tmp_path), _governor(tmp_path))
    backend = router._backend_for(router.config_for("local-agent"))
    assert backend.name == "local"


def test_missing_api_key_raises_config_error(tmp_path):
    router = ModelRouter(
        _models_cfg(), Settings(_env_file=None, openai_api_key=None), _telemetry(tmp_path), _governor(tmp_path)
    )
    with pytest.raises(ConfigError, match="OPENAI_API_KEY"):
        router._backend_for(router.config_for("sast"))


@pytest.mark.asyncio
async def test_complete_reserves_charges_and_records_telemetry(tmp_path, monkeypatch):
    governor = _governor(tmp_path)
    telemetry = _telemetry(tmp_path)
    router = ModelRouter(_models_cfg(), _settings(), telemetry, governor)

    fake_result = CompletionResult(
        parsed=Verdict(ok=True),
        usage=Usage(input_tokens=100, output_tokens=50, cached_input_tokens=10, reasoning_tokens=5),
        model="gpt-5",
    )
    mock_complete = AsyncMock(return_value=fake_result)
    backend = router._backend_for(router.config_for("sast"))
    monkeypatch.setattr(backend, "complete", mock_complete)

    result = await router.complete(
        agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict
    )

    assert result is fake_result
    mock_complete.assert_awaited_once()
    # reservation was released/charged, nothing left outstanding
    assert governor.reserved_usd == pytest.approx(0.0)
    assert governor.spent_usd > 0
    totals = telemetry.totals()
    assert totals["by_agent"]["sast"] > 0
    assert totals["total_tokens"] == 150


@pytest.mark.asyncio
async def test_complete_propagates_budget_paused_without_calling_backend(tmp_path, monkeypatch):
    governor = _governor(tmp_path, budget=0.0000001)  # anything will exceed this
    telemetry = _telemetry(tmp_path)
    router = ModelRouter(_models_cfg(), _settings(), telemetry, governor)

    backend = router._backend_for(router.config_for("sast"))
    mock_complete = AsyncMock()
    monkeypatch.setattr(backend, "complete", mock_complete)

    with pytest.raises(BudgetPaused):
        await router.complete(
            agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict
        )
    mock_complete.assert_not_awaited()


@pytest.mark.asyncio
async def test_complete_releases_reservation_on_backend_error(tmp_path, monkeypatch):
    governor = _governor(tmp_path)
    telemetry = _telemetry(tmp_path)
    router = ModelRouter(_models_cfg(), _settings(), telemetry, governor)

    backend = router._backend_for(router.config_for("sast"))
    monkeypatch.setattr(backend, "complete", AsyncMock(side_effect=RuntimeError("boom")))

    with pytest.raises(RuntimeError, match="boom"):
        await router.complete(
            agent="sast", phase="ai-sast", messages=_msgs(), response_model=Verdict
        )

    assert governor.reserved_usd == pytest.approx(0.0)
    assert governor.spent_usd == pytest.approx(0.0)


def test_backends_are_cached_per_provider_and_base_url(tmp_path):
    router = ModelRouter(_models_cfg(), _settings(), _telemetry(tmp_path), _governor(tmp_path))
    b1 = router._backend_for(router.config_for("sast"))
    b2 = router._backend_for(router.config_for("report"))
    assert b1 is b2  # both openai, same base_url -> shared backend instance
