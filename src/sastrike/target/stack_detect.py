"""Detect which tech stacks live in a target tree, from manifest files near the root.

Walks up to depth 3 (directories), skipping vendor-ish dirs, looking for composer.json,
package.json, and Python manifests (manage.py, pyproject.toml, requirements*.txt, setup.py).
Multiple stacks in one repo are expected (e.g. a Laravel backend + a React frontend).

A language with source files and no manifest is not found here: `build_analysis_set` adds it, from
the files that will actually be scanned, so read a run's stacks from its analysis set.
"""

from __future__ import annotations

import json
from pathlib import Path

from sastrike.contracts.index import Stack, StackDetection
from sastrike.logging import get_logger

log = get_logger(__name__)

MAX_DEPTH = 3
SKIP_DIR_NAMES = {"vendor", "node_modules", ".git", ".venv", "venv", "site-packages"}

JS_NODE_FRAMEWORKS = ("express", "fastify", "koa", "next")


def _rel_dir(root: Path, d: Path) -> str:
    rel = d.relative_to(root).as_posix()
    return rel if rel else "."


def _depth(root: Path, d: Path) -> int:
    rel = d.relative_to(root)
    return len(rel.parts)


def _iter_dirs(root: Path):
    """Yield directories under root, up to MAX_DEPTH, pruning skip dirs."""
    yield root
    stack = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        if depth >= MAX_DEPTH:
            continue
        try:
            children = sorted(current.iterdir())
        except OSError:
            continue
        for child in children:
            if not child.is_dir() or child.is_symlink():
                continue
            if child.name in SKIP_DIR_NAMES:
                continue
            yield child
            stack.append((child, depth + 1))


def _read_json(path: Path) -> dict | None:
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _detect_php(root: Path, d: Path) -> StackDetection | None:
    composer = d / "composer.json"
    if not composer.is_file():
        return None
    data = _read_json(composer)
    if data is None:
        return None
    require = data.get("require") or {}
    if not isinstance(require, dict):
        require = {}
    laravel_version = require.get("laravel/framework")
    rel = _rel_dir(root, d)
    if laravel_version and (d / "artisan").is_file():
        return StackDetection(
            stack=Stack.PHP_LARAVEL,
            root=rel,
            evidence=[f"composer.json: laravel/framework {laravel_version}", "artisan"],
            version=str(laravel_version),
        )
    return StackDetection(stack=Stack.PHP_GENERIC, root=rel, evidence=["composer.json"], version=None)


def _detect_js(root: Path, d: Path) -> StackDetection | None:
    pkg = d / "package.json"
    if not pkg.is_file():
        return None
    data = _read_json(pkg)
    if data is None:
        return None
    deps: dict = {}
    for key in ("dependencies", "devDependencies"):
        section = data.get(key)
        if isinstance(section, dict):
            deps.update(section)
    rel = _rel_dir(root, d)

    if "react" in deps:
        return StackDetection(
            stack=Stack.JS_REACT,
            root=rel,
            evidence=[f"package.json: react {deps['react']}"],
            version=str(deps["react"]),
        )
    for fw in JS_NODE_FRAMEWORKS:
        if fw in deps:
            return StackDetection(
                stack=Stack.JS_NODE,
                root=rel,
                evidence=[f"package.json: {fw} {deps[fw]}"],
                version=str(deps[fw]),
            )
    return StackDetection(stack=Stack.JS_GENERIC, root=rel, evidence=["package.json"], version=None)


def _detect_python(root: Path, d: Path) -> StackDetection | None:
    manage_py = d / "manage.py"
    requirement_files = sorted(d.glob("requirements*.txt"))
    pyproject = d / "pyproject.toml"
    setup_py = d / "setup.py"

    manifests = requirement_files + ([pyproject] if pyproject.is_file() else []) + ([setup_py] if setup_py.is_file() else [])
    if not manage_py.is_file() and not manifests:
        return None

    rel = _rel_dir(root, d)

    if manage_py.is_file():
        return StackDetection(stack=Stack.PYTHON_DJANGO, root=rel, evidence=["manage.py"], version=None)

    combined_text = ""
    for f in manifests:
        text = _read_text(f)
        if text:
            combined_text += text.lower() + "\n"

    if "django" in combined_text:
        evidence_file = next((f.name for f in manifests if "django" in (_read_text(f) or "").lower()), manifests[0].name)
        return StackDetection(stack=Stack.PYTHON_DJANGO, root=rel, evidence=[f"{evidence_file}: django"], version=None)

    if "flask" in combined_text:
        evidence_file = next((f.name for f in manifests if "flask" in (_read_text(f) or "").lower()), manifests[0].name)
        return StackDetection(stack=Stack.PYTHON_FLASK, root=rel, evidence=[f"{evidence_file}: flask"], version=None)

    evidence = [f.name for f in manifests]
    return StackDetection(stack=Stack.PYTHON_GENERIC, root=rel, evidence=evidence, version=None)


def detect_stacks(root: Path) -> list[StackDetection]:
    """Detect all stacks present under `root`, walking up to MAX_DEPTH directories."""
    root = Path(root)
    detections: list[StackDetection] = []
    for d in _iter_dirs(root):
        for detector in (_detect_php, _detect_js, _detect_python):
            detection = detector(root, d)
            if detection is not None:
                detections.append(detection)

    detections.sort(key=lambda sd: (sd.root, sd.stack.value))
    log.info("stacks.detected", count=len(detections), stacks=[f"{sd.stack}@{sd.root}" for sd in detections])
    return detections
