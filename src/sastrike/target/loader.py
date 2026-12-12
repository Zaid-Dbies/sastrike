"""Load and validate the scan target."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel

from sastrike.logging import get_logger

log = get_logger(__name__)


class TargetError(Exception):
    """Raised when the given path is not a usable scan target."""


class Target(BaseModel):
    root: Path
    name: str


def load_target(path: str | Path) -> Target:
    """Validate `path` exists, is a directory, and resolve it (symlinks followed for the root itself)."""
    p = Path(path).expanduser()
    try:
        resolved = p.resolve(strict=True)
    except FileNotFoundError as exc:
        raise TargetError(f"target path does not exist: {p}") from exc
    except OSError as exc:
        raise TargetError(f"could not resolve target path: {p} ({exc})") from exc

    if not resolved.is_dir():
        raise TargetError(f"target path is not a directory: {resolved}")

    target = Target(root=resolved, name=resolved.name)
    log.info("target.loaded", root=str(target.root), name=target.name)
    return target
