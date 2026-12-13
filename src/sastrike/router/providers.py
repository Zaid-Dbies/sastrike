"""The model providers Sastrike can talk to, and the fixed facts about each one.

What is fixed lives here: how a provider is spoken to, where it is, and which environment variable
holds its key. Which models to use is not fixed and lives in `config/models.yaml` (`providers:`).

Three ways of speaking:
  responses   OpenAI's Responses API (router/openai_backend.py)
  anthropic   Claude's own Messages API (router/anthropic_backend.py)
  chat        the Chat Completions format nearly every other service offers (router/chat_backend.py)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlparse

Kind = Literal["responses", "anthropic", "chat"]

DEFAULT_PROVIDER = "openai"
# Stands in for a model name when a provider needs one and none was given. Nothing is ever sent to it.
MODEL_NOT_SET = "model-not-set"
TIERS: tuple[str, ...] = ("strong", "mid", "small", "tiny")
# A model name typed into a form or an env file: plain characters only, so it cannot carry anything else.
MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,119}$")


@dataclass(frozen=True)
class Provider:
    name: str
    label: str
    kind: Kind
    key_env: str
    base_url: str | None  # None: the library's own default, or (for "custom") OPENAI_BASE_URL
    host: str             # shown to the user before any code is sent
    needs_model: bool = False  # no built-in model list: the user names the model
    in_ui: bool = True


PROVIDERS: dict[str, Provider] = {
    p.name: p
    for p in (
        Provider("openai", "OpenAI", "responses", "OPENAI_API_KEY", None, "api.openai.com"),
        Provider("anthropic", "Claude (Anthropic)", "anthropic", "ANTHROPIC_API_KEY", None, "api.anthropic.com"),
        Provider(
            "gemini", "Gemini (Google)", "chat", "GEMINI_API_KEY",
            "https://generativelanguage.googleapis.com/v1beta/openai/", "generativelanguage.googleapis.com",
        ),
        Provider("openrouter", "OpenRouter", "chat", "OPENROUTER_API_KEY", "https://openrouter.ai/api/v1", "openrouter.ai", needs_model=True),
        Provider("groq", "Groq", "chat", "GROQ_API_KEY", "https://api.groq.com/openai/v1", "api.groq.com", needs_model=True),
        Provider("deepseek", "DeepSeek", "chat", "DEEPSEEK_API_KEY", "https://api.deepseek.com", "api.deepseek.com", needs_model=True),
        Provider("mistral", "Mistral", "chat", "MISTRAL_API_KEY", "https://api.mistral.ai/v1", "api.mistral.ai", needs_model=True),
        Provider("xai", "xAI (Grok)", "chat", "XAI_API_KEY", "https://api.x.ai/v1", "api.x.ai", needs_model=True),
        # Any other service or a model on your own machine that speaks Chat Completions. Its address
        # comes from OPENAI_BASE_URL in .env only: an address typed into a web form could send the
        # user's code anywhere, so the web UI does not offer it.
        Provider("custom", "Other (OpenAI-compatible)", "chat", "OPENAI_API_KEY", None, "the address in OPENAI_BASE_URL", needs_model=True, in_ui=False),
    )
}


# Other names people write for a provider.
ALIASES: dict[str, str] = {"claude": "anthropic", "google": "gemini", "grok": "xai"}
ANTHROPIC_BASE_URL = "https://api.anthropic.com"


def canonical_name(name: str | None) -> str | None:
    """The table's name for `name` (case and common aliases folded), or None if it is not known."""
    key = (name or "").strip().lower()
    key = ALIASES.get(key, key)
    return key if key in PROVIDERS else None


class UnknownProviderError(ValueError):
    """The provider name is not one Sastrike knows; `str(exc)` is safe to show the user."""


def get_provider(name: str | None) -> Provider:
    provider = PROVIDERS.get(canonical_name(name or DEFAULT_PROVIDER) or "")
    if provider is None:
        raise UnknownProviderError(
            f"unknown model provider {name!r}. Use one of: {', '.join(PROVIDERS)}."
        )
    return provider


def endpoint_host(provider: Provider, base_url: str | None) -> str:
    """The host the code goes to: the address in use when there is one, else the provider's own."""
    url = base_url or provider.base_url
    if url:
        return urlparse(url).hostname or url
    return provider.host


def egress_targets(models_cfg: object, settings: object) -> tuple[str, str]:
    """(providers, hosts) the configured agents will really talk to, as text for the consent screen.
    Read from the agents themselves, not from the chosen provider alone: an agent written by hand in
    models.yaml to use another provider, or a local server, must be named before any code is sent."""
    providers: list[str] = []
    hosts: list[str] = []
    for entry in models_cfg.agents.values():  # type: ignore[attr-defined]
        name = entry.provider
        if name == "local":
            url = (entry.extra or {}).get("base_url") or settings.openai_base_url  # type: ignore[attr-defined]
            host = (urlparse(url).hostname or url) if url else "(no address set)"
        elif name in PROVIDERS:
            host = endpoint_host(PROVIDERS[name], settings.base_url_for(name))  # type: ignore[attr-defined]
        else:
            host = "(unknown provider)"
        if name not in providers:
            providers.append(name)
        if host not in hosts:
            hosts.append(host)
    pairs = sorted(zip(providers, hosts, strict=False)) if len(providers) == len(hosts) else None
    if pairs:
        return ", ".join(p for p, _ in pairs), ", ".join(h for _, h in pairs)
    return ", ".join(sorted(providers)), ", ".join(sorted(hosts))
