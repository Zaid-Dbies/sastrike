"""Suggest Research Center topics from the user's own scanned projects.

Reads which stacks were detected in each previously-scanned project (`sastrike.target.stack_detect`)
and pulls the framework plus its DIRECT dependencies -- names and pinned versions only -- from the
project's own lock/requirements files:

- PHP:    composer.json `require` (direct deps) resolved to pinned versions via composer.lock
- JS:     package.json `dependencies` (direct deps) resolved to pinned versions via package-lock.json
- Python: `name==version` lines in requirements*.txt

Nothing else from the project (code, paths, findings, notes) is ever read. No network.

Sastrike scans possibly hostile/untrusted project trees, so every manifest/lock file is read through
`_safe_read_text`: it refuses anything that resolves outside the expected root (a symlink escape), is
not a plain regular file (a FIFO/device/socket someone dropped in the tree -- reading one of those can
hang), or is larger than `_MAX_MANIFEST_BYTES` (a crafted giant lock file). Any of those cases is
treated the same as "no data here" -- skipped and logged, never raised."""

from __future__ import annotations

import json
import re
from pathlib import Path

from sastrike.contracts.index import Stack, StackDetection
from sastrike.logging import get_logger
from sastrike.research.schemas import Topic
from sastrike.safe_read import safe_read_text
from sastrike.target.stack_detect import JS_NODE_FRAMEWORKS, detect_stacks

log = get_logger(__name__)

_FRAMEWORK_MAP: dict[Stack, tuple[str, str]] = {
    Stack.PHP_LARAVEL: ("laravel/framework", "Packagist"),
    Stack.JS_REACT: ("react", "npm"),
    Stack.PYTHON_DJANGO: ("django", "PyPI"),
    Stack.PYTHON_FLASK: ("flask", "PyPI"),
}

_PHP_STACKS = (Stack.PHP_LARAVEL, Stack.PHP_GENERIC)
_JS_STACKS = (Stack.JS_REACT, Stack.JS_NODE, Stack.JS_GENERIC)
_PYTHON_STACKS = (Stack.PYTHON_DJANGO, Stack.PYTHON_FLASK, Stack.PYTHON_GENERIC)

# Only an exact "name==version" pin is read (comments, "-r other.txt" includes, and range specifiers
# like "pkg>=1.0" are intentionally ignored); a name with an extras marker ("pkg[extra]==1.0") is not
# matched by this pattern either and is silently skipped, same as any other line this can't parse.
_REQUIREMENT_LINE = re.compile(r"^([A-Za-z0-9_.\-]+)==([A-Za-z0-9_.\-]+)\s*(?:[;#].*)?$")

_MAX_MANIFEST_BYTES = 5 * 1024 * 1024  # manifests/lock files are never legitimately larger than this

# Package names and versions come from possibly hostile project trees and end up in the researcher
# prompt (inside an untrusted block) and in outbound OSV queries, so only names that follow each
# ecosystem's own naming grammar are accepted, and only short, plain version strings.
_NAME_GRAMMAR: dict[str, tuple[re.Pattern[str], int]] = {
    "npm": (re.compile(r"^(@[a-z0-9\-~][a-z0-9\-._~]*/)?[a-z0-9\-~][a-z0-9\-._~]*$"), 214),
    "Packagist": (re.compile(r"^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]?|-{0,2})[a-z0-9]+)*$"), 1000),
    "PyPI": (re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$"), 100),
}
_VERSION_GRAMMAR = re.compile(r"^[A-Za-z0-9.+_~^*<>=!| -]{1,64}$")


def scanned_project_roots(runs_dir: Path) -> list[Path]:
    """Unique, existing `target_root` values found in `runs/*/manifest.json`, sorted."""
    runs_dir = Path(runs_dir)
    roots: set[Path] = set()
    for manifest_path in runs_dir.glob("*/manifest.json"):
        data = _read_json(manifest_path, runs_dir)
        if not data:
            continue
        target_root = data.get("target_root")
        if not target_root:
            continue
        root = Path(target_root)
        if root.is_dir():
            roots.add(root)
    return sorted(roots)


def suggest_topics(roots: list[Path], exclude_names: list[str]) -> list[Topic]:
    """Suggest package topics from each root's detected framework plus its direct dependencies.

    Deduplicated by (name, ecosystem), sorted by name. Roots whose directory name is in
    `exclude_names` are skipped entirely."""
    exclude = set(exclude_names or [])
    merged: dict[tuple[str, str], str | None] = {}

    for project_root in roots:
        project_root = Path(project_root)
        if project_root.name in exclude:
            continue
        for detection in detect_stacks(project_root):
            stack_dir = project_root if detection.root == "." else project_root / detection.root
            if detection.stack in _PHP_STACKS:
                _apply_framework(merged, detection)
                for key, version in _composer_topics(stack_dir, project_root).items():
                    _merge(merged, key, version)
            elif detection.stack in _JS_STACKS:
                if detection.stack == Stack.JS_NODE:
                    fw_name = _js_node_framework_name(stack_dir, project_root)
                    if fw_name:
                        _merge(merged, (fw_name, "npm"), detection.version)
                else:
                    _apply_framework(merged, detection)
                for key, version in _npm_topics(stack_dir, project_root).items():
                    _merge(merged, key, version)
            elif detection.stack in _PYTHON_STACKS:
                _apply_framework(merged, detection)
                for key, version in _requirements_topics(stack_dir, project_root).items():
                    _merge(merged, key, version)

    topics = [
        Topic(name=name, kind="package", ecosystem=ecosystem, version=version, source="suggested")
        for (name, ecosystem), version in merged.items()
    ]
    topics.sort(key=lambda t: t.name)
    return topics


def _apply_framework(merged: dict[tuple[str, str], str | None], detection: StackDetection) -> None:
    mapping = _FRAMEWORK_MAP.get(detection.stack)
    if mapping is not None:
        _merge(merged, mapping, detection.version)


def _merge(merged: dict[tuple[str, str], str | None], key: tuple[str, str], version: object) -> None:
    """Add `key` if new, or upgrade an existing entry to a concrete version. Never overwrite a known
    version with an unknown (None) one. Names that do not follow the ecosystem's grammar are skipped;
    versions that are not plain short strings become None (`_valid_version`)."""
    name, ecosystem = key
    if not _valid_name(name, ecosystem):
        log.debug("research.topics.invalid_package_name_skipped", ecosystem=ecosystem)
        return
    clean = _valid_version(version)
    if clean is not None or key not in merged:
        merged[key] = clean


def _valid_name(name: object, ecosystem: str) -> bool:
    grammar = _NAME_GRAMMAR.get(ecosystem)
    if grammar is None or not isinstance(name, str):
        return False
    pattern, max_len = grammar
    return len(name) <= max_len and pattern.fullmatch(name) is not None


def _valid_version(version: object) -> str | None:
    """A version string as read from a manifest/lock/detection, `v`-prefix stripped, or None when it
    is not a string or not a short plain version/constraint (`_VERSION_GRAMMAR`)."""
    if not isinstance(version, str):
        return None
    version = _strip_v_prefix(version)
    return version if _VERSION_GRAMMAR.fullmatch(version) else None


def _strip_v_prefix(version: str) -> str:
    if len(version) > 1 and version[0] == "v" and version[1].isdigit():
        return version[1:]
    return version


def _safe_read_text(path: Path, root: Path) -> str | None:
    """Manifest/lock-file-sized safe read -- see `sastrike.safe_read.safe_read_text` for the actual
    containment/regular-file/size-cap logic (shared with `sastrike.kb.export`'s snippet reads, which
    use a different cap)."""
    return safe_read_text(path, root, max_bytes=_MAX_MANIFEST_BYTES)


def _read_json(path: Path, root: Path) -> dict | None:
    text = _safe_read_text(path, root)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _composer_topics(stack_dir: Path, root: Path) -> dict[tuple[str, str], str | None]:
    composer_json = _read_json(stack_dir / "composer.json", root)
    if composer_json is None:
        return {}
    require = composer_json.get("require")
    if not isinstance(require, dict):
        return {}
    names = [n for n in require if n != "php" and not n.startswith("ext-")]
    if not names:
        return {}

    lock = _read_json(stack_dir / "composer.lock", root) or {}
    packages = lock.get("packages")
    locked_versions: dict[str, str | None] = {}
    if isinstance(packages, list):
        for pkg in packages:
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                locked_versions[pkg["name"]] = _valid_version(pkg.get("version"))

    return {(name, "Packagist"): locked_versions.get(name) for name in names}


def _npm_topics(stack_dir: Path, root: Path) -> dict[tuple[str, str], str | None]:
    package_json = _read_json(stack_dir / "package.json", root)
    if package_json is None:
        return {}
    deps = package_json.get("dependencies")
    if not isinstance(deps, dict) or not deps:
        return {}

    lock = _read_json(stack_dir / "package-lock.json", root) or {}
    packages = lock.get("packages")
    locked: dict = packages if isinstance(packages, dict) else {}

    out: dict[tuple[str, str], str | None] = {}
    for name in deps:
        entry = locked.get(f"node_modules/{name}")
        out[(name, "npm")] = _valid_version(entry.get("version")) if isinstance(entry, dict) else None
    return out


def _requirements_topics(stack_dir: Path, root: Path) -> dict[tuple[str, str], str | None]:
    out: dict[tuple[str, str], str | None] = {}
    for req_file in sorted(stack_dir.glob("requirements*.txt")):
        text = _safe_read_text(req_file, root)
        if text is None:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            match = _REQUIREMENT_LINE.match(line)
            if match:
                name, version = match.group(1), match.group(2)
                out[(name.lower(), "PyPI")] = version
    return out


def _js_node_framework_name(stack_dir: Path, root: Path) -> str | None:
    package_json = _read_json(stack_dir / "package.json", root)
    if package_json is None:
        return None
    deps: dict = {}
    for key in ("dependencies", "devDependencies"):
        section = package_json.get(key)
        if isinstance(section, dict):
            deps.update(section)
    for fw in JS_NODE_FRAMEWORKS:
        if fw in deps:
            return fw
    return None
