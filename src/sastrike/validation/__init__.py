"""Anti-hallucination validator: confirms an AI-emitted finding's file:line exists and its snippet
matches reality before it is ever shown as real."""

from __future__ import annotations

from sastrike.validation.validator import (
    ValidationOutcome,
    validate_all,
    validate_and_emit,
    validate_finding,
)

__all__ = ["ValidationOutcome", "validate_all", "validate_and_emit", "validate_finding"]
