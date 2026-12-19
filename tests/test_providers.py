"""Choosing a model provider: the provider table, the per-provider model mapping in models.yaml, and
the settings that pick one."""

from __future__ import annotations

import pytest

from sastrike.config import (
    AgentModelEntry,
    EstimatorConfig,
    ModelsConfig,
    PriceEntry,
    Settings,
    load_config,
)
from sastrike.router.base import Usage
from sastrike.router.pricing import price_for, usd_for
from sastrike.router.providers import (
    MODEL_NOT_SET,
    PROVIDERS,
    TIERS,
    UnknownProviderError,
    endpoint_host,
    get_provider,
)


def _cfg() -> ModelsConfig:
    return ModelsConfig(
        agents={
            "sast": AgentModelEntry(provider="openai", model="gpt-5.5", tier="strong", reasoning_effort="high", max_output_tokens=16000),
            "orchestrator": AgentModelEntry(provider="openai", model="gpt-5.4-nano", tier="tiny", temperature=0),
        },
        prices={
            "gpt-5.5": PriceEntry(input=5.0, cached_input=0.5, output=30.0),
            "gpt-5.4-nano": PriceEntry(input=0.2, cached_input=0.02, output=1.25),
            "claude-opus-5-5": PriceEntry(input=4.0, cached_input=0.2, output=20.0, cache_write=5.0),
            "claude-haiku-5-5": PriceEntry(input=0.1, cached_input=0.01, output=0.5),
        },
        providers={"anthropic": {"strong": "claude-opus-5-5", "mid": "claude-opus-5-5", "small": "claude-sonnet-5-5", "tiny": "claude-haiku-5-5"}},
        fallback_price=PriceEntry(input=5.0, cached_input=5.0, output=30.0),
        estimator=EstimatorConfig(passes={}),
    )


def _settings(**kw) -> Settings:
    return Settings(_env_file=None, **kw)


def test_default_provider_is_openai():
    assert get_provider(None).name == "openai"
    assert get_provider("  Anthropic ").kind == "anthropic"


def test_unknown_provider_is_refused_with_the_known_names():
    with pytest.raises(UnknownProviderError, match="openai"):
        get_provider("nope")


def test_openai_keeps_the_models_already_configured():
    cfg = _cfg()
    assert cfg.for_provider("openai", None) is cfg


def test_another_provider_gets_its_own_model_for_each_agent_tier():
    out = _cfg().for_provider("anthropic", None)
    assert out.agents["sast"].provider == "anthropic"
    assert out.agents["sast"].model == "claude-opus-5-5"
    assert out.agents["orchestrator"].model == "claude-haiku-5-5"
    # everything else about the agent is kept
    assert out.agents["sast"].reasoning_effort == "high"
    assert out.agents["sast"].max_output_tokens == 16000
    assert out.price_note == ""


def test_a_named_model_is_used_for_every_agent():
    out = _cfg().for_provider("openai", "gpt-5.5")
    assert {e.model for e in out.agents.values()} == {"gpt-5.5"}
    out = _cfg().for_provider("groq", "some/model-70b")
    assert {e.model for e in out.agents.values()} == {"some/model-70b"}
    assert {e.provider for e in out.agents.values()} == {"groq"}


def test_a_provider_without_a_model_list_waits_for_a_model_name():
    out = _cfg().for_provider("groq", None)
    assert {e.model for e in out.agents.values()} == {MODEL_NOT_SET}
    assert out.model_problem() and "model" in out.model_problem()
    assert _cfg().for_provider("anthropic", None).model_problem() is None


def test_a_model_with_no_price_gets_the_fallback_price_and_says_so():
    out = _cfg().for_provider("groq", "some/model-70b")
    assert price_for("some/model-70b", out.prices).output == 30.0
    assert "some/model-70b" in out.price_note
    # a known model is not touched
    assert price_for("gpt-5.5", out.prices).input == 5.0


def test_settings_pick_the_provider_and_its_key():
    s = _settings(sastrike_provider="Anthropic", anthropic_api_key="sk-ant-x", openai_api_key="sk-o")
    assert s.provider_name() == "anthropic"
    assert s.api_key_for("anthropic") == "sk-ant-x"
    assert s.api_key_for("openai") == "sk-o"
    assert s.has_model_key() is True
    assert _settings(sastrike_provider="gemini", openai_api_key="sk-o").has_model_key() is False
    assert _settings().provider_name() == "openai"


def test_an_unknown_provider_setting_falls_back_to_openai_rather_than_crashing_startup():
    assert _settings(sastrike_provider="nope").provider_name() == "openai"


def test_custom_provider_uses_the_openai_key_and_address():
    s = _settings(sastrike_provider="custom", openai_api_key="k", openai_base_url="http://localhost:11434/v1")
    assert s.api_key_for("custom") == "k"
    assert s.base_url_for("custom") == "http://localhost:11434/v1"
    assert endpoint_host(get_provider("custom"), s.base_url_for("custom")) == "localhost"
    assert endpoint_host(get_provider("anthropic"), None) == "api.anthropic.com"
    assert endpoint_host(get_provider("gemini"), _settings().base_url_for("gemini")) == "generativelanguage.googleapis.com"


def test_cache_writes_are_billed_at_their_own_price_when_the_provider_has_one():
    price = PriceEntry(input=4.0, cached_input=0.2, output=20.0, cache_write=5.0)
    usage = Usage(input_tokens=1_000_000, output_tokens=0, cached_input_tokens=200_000, cache_write_tokens=300_000)
    assert usd_for(usage, price) == pytest.approx(0.5 * 4.0 + 0.2 * 0.2 + 0.3 * 5.0)
    # no cache-write price: those tokens are ordinary input, as before
    plain = PriceEntry(input=4.0, cached_input=0.2, output=20.0)
    assert usd_for(usage, plain) == pytest.approx(0.8 * 4.0 + 0.2 * 0.2)


def test_the_shipped_config_has_a_tier_for_every_agent_and_a_price_for_every_listed_model():
    _, models, _ = load_config()
    for name, entry in models.agents.items():
        assert entry.tier in TIERS, name
    for provider, tiers in models.providers.items():
        assert provider in PROVIDERS, provider
        assert set(tiers) == set(TIERS), provider
        for model in tiers.values():
            price_for(model, models.prices)  # raises if missing


def test_the_shipped_config_maps_claude_and_gemini():
    _, models, _ = load_config()
    claude = models.for_provider("anthropic", None)
    assert claude.agents["sast"].model == "claude-opus-5-5"
    assert claude.price_note == ""
    gemini = models.for_provider("gemini", None)
    assert gemini.agents["sast"].model.startswith("gemini-")
    assert gemini.price_note == ""


def test_common_other_names_for_a_provider_are_understood():
    assert _settings(sastrike_provider="claude").provider_name() == "anthropic"
    assert _settings(sastrike_provider="google").provider_name() == "gemini"
    assert _settings(sastrike_provider="grok").provider_name() == "xai"


def test_what_the_user_is_told_covers_every_provider_the_agents_really_use():
    """An agent written by hand to use another provider must show up before any code is sent."""
    from sastrike.router.providers import egress_targets

    cfg = _cfg()
    cfg.agents["orchestrator"] = cfg.agents["orchestrator"].model_copy(update={"provider": "anthropic", "model": "claude-haiku-5-5"})
    cfg.agents["extra"] = AgentModelEntry(provider="local", model="m", extra={"base_url": "http://box.lan:8000/v1"})
    provider, host = egress_targets(cfg, _settings(openai_api_key="k"))
    assert provider == "anthropic, local, openai"
    assert host == "api.anthropic.com, box.lan, api.openai.com"
    assert egress_targets(_cfg(), _settings(openai_base_url="https://proxy.example/v1")) == ("openai", "proxy.example")
    custom = _cfg().for_provider("custom", "m")
    assert egress_targets(custom, _settings(sastrike_provider="custom", openai_base_url="http://localhost:11434/v1")) == ("custom", "localhost")


# ------------------------------------------------------- your own price, and the Auditor's own model


def _full_cfg() -> ModelsConfig:
    cfg = _cfg()
    agents = {**cfg.agents, "auditor": AgentModelEntry(provider="openai", model="gpt-5.5", tier="strong", max_output_tokens=16000)}
    return cfg.model_copy(update={"agents": agents})


def test_a_price_given_for_a_named_model_replaces_the_rough_fallback():
    mine = PriceEntry(input=0.4, cached_input=0.1, output=1.6)
    out = _cfg().for_provider("openrouter", "vendor/some-model", prices={"vendor/some-model": mine})
    assert price_for("vendor/some-model", out.prices) == mine
    assert out.price_note == ""


def test_a_price_given_for_a_model_that_has_a_list_price_wins_over_the_list():
    """The same model can cost something else through another service (OpenRouter, a reseller)."""
    mine = PriceEntry(input=6.0, cached_input=6.0, output=36.0)
    out = _cfg().for_provider("openrouter", "gpt-5.5", prices={"gpt-5.5": mine})
    assert price_for("gpt-5.5", out.prices) == mine


def test_a_price_for_a_model_that_is_not_in_use_is_ignored():
    out = _cfg().for_provider("anthropic", None, prices={"vendor/some-model": PriceEntry(input=1, cached_input=1, output=1)})
    assert "vendor/some-model" not in out.prices


def test_the_auditor_can_use_another_model_than_the_other_steps():
    out = _full_cfg().for_provider("openrouter", "vendor/main-model", auditor_model="vendor/audit-model")
    assert out.agents["auditor"].model == "vendor/audit-model"
    assert out.agents["sast"].model == "vendor/main-model" and out.agents["orchestrator"].model == "vendor/main-model"
    assert {e.provider for e in out.agents.values()} == {"openrouter"}
    assert "vendor/audit-model" in out.price_note and "vendor/main-model" in out.price_note


def test_the_auditor_model_alone_keeps_the_recommended_models_for_the_rest():
    out = _full_cfg().for_provider("openai", None, auditor_model="gpt-5.4-nano")
    assert out.agents["auditor"].model == "gpt-5.4-nano" and out.agents["sast"].model == "gpt-5.5"
    claude = _full_cfg().for_provider("anthropic", None, auditor_model="claude-haiku-5-5")
    assert claude.agents["auditor"].model == "claude-haiku-5-5" and claude.agents["sast"].model == "claude-opus-5-5"


def test_a_provider_that_needs_a_model_still_needs_the_main_one():
    out = _full_cfg().for_provider("groq", None, auditor_model="some/audit-model")
    assert out.model_problem() is not None


def test_settings_carry_the_prices_and_the_auditor_model_from_the_env_file(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "SASTRIKE_PROVIDER=openrouter\nSASTRIKE_MODEL=vendor/main-model\n"
        "SASTRIKE_PRICE_INPUT=0.4\nSASTRIKE_PRICE_OUTPUT=1.6\nSASTRIKE_PRICE_CACHED_INPUT=0.1\n"
        "SASTRIKE_AUDITOR_MODEL=vendor/audit-model\n"
        "SASTRIKE_AUDITOR_PRICE_INPUT=2\nSASTRIKE_AUDITOR_PRICE_OUTPUT=8\n",
        encoding="utf-8",
    )
    settings = Settings(_env_file=str(env))
    assert settings.custom_prices() == {
        "vendor/main-model": PriceEntry(input=0.4, cached_input=0.1, output=1.6),
        # no cached price given: cached text is counted at the full input price
        "vendor/audit-model": PriceEntry(input=2.0, cached_input=2.0, output=8.0),
    }
    models = settings.chosen_models(_full_cfg())
    assert models.agents["auditor"].model == "vendor/audit-model" and models.price_note == ""
    assert price_for(models.agents["sast"].model, models.prices).output == 1.6
    assert price_for(models.agents["auditor"].model, models.prices).output == 8.0


@pytest.mark.parametrize(
    "lines",
    [
        "SASTRIKE_PRICE_INPUT=0.4\n",  # half a price is no price
        "SASTRIKE_PRICE_INPUT=-1\nSASTRIKE_PRICE_OUTPUT=2\n",
        "SASTRIKE_PRICE_INPUT=nan\nSASTRIKE_PRICE_OUTPUT=2\n",
    ],
)
def test_an_unusable_price_in_the_env_file_is_ignored_not_fatal(tmp_path, lines):
    env = tmp_path / ".env"
    env.write_text("SASTRIKE_PROVIDER=openrouter\nSASTRIKE_MODEL=vendor/main-model\n" + lines, encoding="utf-8")
    assert Settings(_env_file=str(env)).custom_prices() == {}


def test_a_price_without_a_named_model_belongs_to_nothing(tmp_path):
    env = tmp_path / ".env"
    env.write_text("SASTRIKE_PRICE_INPUT=0.4\nSASTRIKE_PRICE_OUTPUT=1.6\n", encoding="utf-8")
    assert Settings(_env_file=str(env)).custom_prices() == {}

