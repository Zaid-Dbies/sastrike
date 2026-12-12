"""Target loading, stack detection and analysis-set construction."""

from __future__ import annotations

from sastrike.target.analysis_set import build_analysis_set, iter_included, language_for, stack_for
from sastrike.target.loader import Target, TargetError, load_target
from sastrike.target.stack_detect import detect_stacks

__all__ = [
    "Target",
    "TargetError",
    "build_analysis_set",
    "detect_stacks",
    "iter_included",
    "language_for",
    "load_target",
    "stack_for",
]
