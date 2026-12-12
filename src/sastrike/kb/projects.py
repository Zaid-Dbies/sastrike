"""Pure helpers for locating/naming/resolving project kb store files (`kb/projects/*.sqlite`).

Split out of `sastrike.cli` so library code -- `sastrike.kb.export`, and
any future non-CLI caller -- can resolve a `--project`-style NAME without pulling in `sastrike.cli`'s
typer/console/`Exit` machinery, and without a `sastrike.kb.export -> sastrike.cli` import that would
leak console output and `typer.Exit` out of a library function. `sastrike.cli`'s own
`_resolve_kb_project` wraps `resolve_project` (catches `LookupError`/`ValueError`, prints, and raises
`typer.Exit(1)`) to keep the CLI's existing behavior exactly as it was before this split."""

from __future__ import annotations

import re
from pathlib import Path

_PROJECT_STEM_RE = re.compile(r"^(?P<name>.+)-[0-9a-f]{8}$")


def list_project_files(cfg) -> list[Path]:
    """Existing `kb/projects/*.sqlite` files, sorted. Never creates the kb dir -- callers that need a
    read-only listing (e.g. `kb show`, an export) rely on that."""
    projects_dir = cfg.kb_path() / "projects"
    if not projects_dir.is_dir():
        return []
    return sorted(projects_dir.glob("*.sqlite"))


def project_name_from_stem(stem: str) -> str:
    """`<name>-<8 hex>` -> `<name>`, stripping only the trailing root-hash segment (not a
    startswith/prefix match -- `app` must not match `app-api-1a2b3c4d`)."""
    m = _PROJECT_STEM_RE.match(stem)
    return m.group("name") if m else stem


def resolve_project(cfg, name: str) -> Path:
    """`--project NAME`, or the full store stem `NAME-8hex` (to pick one of two same-name projects).

    CLI-independent: never prints anything and never raises `typer.Exit`. Raises `LookupError` when
    nothing matches, `ValueError` when `name` is ambiguous (matches more than one store file) -- both
    with a clear, complete message a caller can show the user as-is."""
    files = list_project_files(cfg)
    exact = [p for p in files if p.stem == name]
    if exact:
        return exact[0]
    matches = [p for p in files if project_name_from_stem(p.stem) == name]
    if not matches:
        raise LookupError(f"no project kb matches '{name}' under {cfg.kb_path() / 'projects'}")
    if len(matches) > 1:
        raise ValueError(
            f"'{name}' matches multiple project kb files: "
            + ", ".join(str(p) for p in matches)
            + " — pass the full name (e.g. "
            + matches[0].stem
            + ") as --project"
        )
    return matches[0]
