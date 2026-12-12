"""Builds the `--config` list for an opengrep invocation: the upstream opengrep-rules directories for
whichever stacks are actually present in this target, plus Sastrike's own rules under `rules/sastrike/`."""

from __future__ import annotations

from pathlib import Path

from sastrike.contracts.index import Language

# Language -> the opengrep-rules / rules/sastrike folder name it maps to.
_LANG_TO_STACK_DIR: dict[Language, str] = {
    Language.PHP: "php",
    Language.BLADE: "php",  # Blade compiles to PHP; the same rule set applies
    Language.PYTHON: "python",
    Language.JAVASCRIPT: "javascript",
    Language.JSX: "javascript",
    Language.TYPESCRIPT: "typescript",
    Language.TSX: "typescript",
}

STACK_DIR_NAMES = ("php", "python", "javascript", "typescript")


def stack_dirs_for_languages(languages: set[Language]) -> set[str]:
    return {_LANG_TO_STACK_DIR[lang] for lang in languages if lang in _LANG_TO_STACK_DIR}


def build_config_list(
    *,
    present_languages: set[Language],
    opengrep_rules_root: Path | None,
    sastrike_rules_root: Path,
    kb_rules_root: Path | None = None,
) -> list[Path]:
    """Returns the list of directories to pass as one `--config <dir>` each. Only stacks actually
    present in `present_languages` get their rule dirs included (no point scanning PHP rules against a
    pure-Python target). A dir that doesn't exist (rules repo missing a language, or Sastrike simply
    hasn't written rules for a stack yet) is silently skipped.

    `kb_rules_root`: rules the user adopted from the Research Center live in
    `kb/rules/<stack>/`; that dir is appended after the sastrike dir for the stack only when it exists and
    holds at least one `.yaml` — so with nothing adopted the list is exactly what it was before."""
    stack_dirs = stack_dirs_for_languages(present_languages)
    configs: list[Path] = []

    for stack in sorted(stack_dirs):
        if opengrep_rules_root is not None:
            upstream = opengrep_rules_root / stack
            if upstream.is_dir():
                configs.append(upstream)
        sastrike = sastrike_rules_root / stack
        if sastrike.is_dir():
            configs.append(sastrike)
        if kb_rules_root is not None:
            adopted = kb_rules_root / stack
            if adopted.is_dir() and any(p.is_file() for p in adopted.glob("*.yaml")):
                configs.append(adopted)

    return configs
