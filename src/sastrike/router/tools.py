"""ToolHandler dataclass + JSON-schema argument validation for the router's tool-calling loop
(router/router.py `ModelRouter.complete_with_tools`). Agent-specific tools (agents/tools.py) build
lists of these; the router dispatches them by name and validates arguments before calling `fn`."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import jsonschema

from sastrike.router.base import ToolSpec


@dataclass(frozen=True)
class ToolHandler:
    """`fn` returns a string result — already `wrap_untrusted`-wrapped by the tool implementation
    where it carries analyzed material; a plain `{"error": "..."}` JSON string otherwise."""

    spec: ToolSpec
    fn: Callable[[dict[str, Any]], Awaitable[str]]


class ToolArgumentError(Exception):
    """Raised when a function_call's arguments are not valid JSON, not a JSON object, or fail the
    ToolSpec's JSON schema."""


def parse_tool_arguments(raw: str) -> dict[str, Any]:
    """Parses the raw JSON `arguments` string from a Responses API `function_call` item."""
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ToolArgumentError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ToolArgumentError("arguments must be a JSON object")
    return parsed


def validate_tool_arguments(spec: ToolSpec, arguments: dict[str, Any]) -> None:
    """Validates `arguments` against `spec.parameters` (a JSON schema). Raises ToolArgumentError with
    a human-readable message on failure."""
    try:
        jsonschema.validate(instance=arguments, schema=spec.parameters)
    except jsonschema.ValidationError as exc:
        raise ToolArgumentError(exc.message) from exc
    except jsonschema.SchemaError as exc:
        raise ToolArgumentError(f"invalid schema for tool {spec.name!r}: {exc.message}") from exc
