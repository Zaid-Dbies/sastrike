"""Build the deterministic analysis set: what the AI is allowed to see, and why everything else isn't.

Every file under the target root gets exactly one `AnalysisSetEntry` (included, or excluded with a
reason). Files under excluded directories/patterns are still listed (for accurate counts) but their
content is never read. Symlinks that resolve outside the target root are excluded and never followed.

A directory that's structurally huge and irrelevant (vendor/node_modules, storage, build artifacts,
dotfiles — see `_PRUNE_SAFE_REASONS` in `_iter_all_files`) is pruned from the main walk once matched, so
nested directories inside it are never each independently re-probed for their own prune-worthiness (a
`node_modules/` with thousands of nested package directories costs one probe, not one per directory).
Every file inside still gets its own entry from the exact same `exclude_specs` match and symlink-escape
handling as any other file — pruning only skips computing `language`/`stack` for them.
"""

from __future__ import annotations

import hashlib
import math
import os
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pathspec

from sastrike.config import AnalysisSetConfig
from sastrike.contracts.index import (
    AnalysisSet,
    AnalysisSetEntry,
    ExclusionReason,
    Language,
    ScanMode,
    Stack,
    StackDetection,
)
from sastrike.logging import get_logger
from sastrike.target.baseline import Baseline
from sastrike.target.loader import Target

log = get_logger(__name__)

BINARY_SNIFF_BYTES = 8192
BYTES_PER_TOKEN = 3.5
DIGEST_CHUNK_BYTES = 65536

# Reasons for which we never compute a content digest: either the directory is structurally huge and
# irrelevant (vendor/node_modules, storage, build artifacts, dotfiles) or the file itself can't be
# usefully hashed for incremental purposes (binary, too-large). Everything else (included files, plus
# generated/tests/locale/user-exclude/secret-file) gets a digest so incremental mode can tell whether
# a file the redactor still needs to secret-scan actually changed.
NO_DIGEST_REASONS = {
    ExclusionReason.BINARY,
    ExclusionReason.TOO_LARGE,
    ExclusionReason.DOTFILE,
    ExclusionReason.VENDOR,
    ExclusionReason.STORAGE,
    ExclusionReason.BUILD_ARTIFACT,
}

_STACK_FAMILY = {
    Stack.PHP_LARAVEL: "php",
    Stack.PHP_GENERIC: "php",
    Stack.PYTHON_DJANGO: "python",
    Stack.PYTHON_FLASK: "python",
    Stack.PYTHON_GENERIC: "python",
    Stack.JS_REACT: "js",
    Stack.JS_NODE: "js",
    Stack.JS_GENERIC: "js",
}
_JS_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


def _est_tokens(size_bytes: int) -> int:
    return math.ceil(size_bytes / BYTES_PER_TOKEN)


def language_for(path: str, cfg: AnalysisSetConfig) -> Language:
    """Map a relative path to a Language by extension. '.blade.php' is checked before '.php'."""
    lower = path.lower()
    pairs: list[tuple[str, str]] = [
        (ext, lang) for lang, exts in cfg.languages_by_extension.items() for ext in exts
    ]
    # Longest extension first so '.blade.php' wins over '.php'.
    pairs.sort(key=lambda pair: len(pair[0]), reverse=True)
    for ext, lang in pairs:
        if lower.endswith(ext.lower()):
            try:
                return Language(lang)
            except ValueError:
                continue
    return Language.OTHER


_LOCKFILE_FAMILIES = {
    "composer.json": "php",
    "composer.lock": "php",
    "package.json": "js",
    "package-lock.json": "js",
    "yarn.lock": "js",
    "pnpm-lock.yaml": "js",
    "pipfile.lock": "python",
    "poetry.lock": "python",
    "pyproject.toml": "python",
}


def _family_for_path(path: str) -> str | None:
    """Extension family for a source file, or the ecosystem family for a dependency manifest/lockfile
    by exact basename (composer.lock, package-lock.json, requirements*.txt, …) — those have no
    language-revealing extension of their own, but `stack_for`'s tie-break needs one when two stacks
    share a root (the common monorepo shape): otherwise SCA's own lockfile stack tag falls back to
    input order instead of the manifest's actual ecosystem."""
    lower = path.lower()
    name = lower.rsplit("/", 1)[-1]
    if name in _LOCKFILE_FAMILIES:
        return _LOCKFILE_FAMILIES[name]
    if name.startswith("requirements") and name.endswith(".txt"):
        return "python"
    if lower.endswith(".php"):  # includes .blade.php
        return "php"
    if lower.endswith(".py"):
        return "python"
    if any(lower.endswith(ext) for ext in _JS_EXTENSIONS):
        return "js"
    return None


# A language whose files are scanned but that has no manifest file (requirements.txt, package.json,
# composer.json, ...) is listed as its plain stack, with what to call its files in the evidence.
_PLAIN_STACK = {
    "php": (Stack.PHP_GENERIC, ".php"),
    "python": (Stack.PYTHON_GENERIC, ".py"),
    "js": (Stack.JS_GENERIC, "JavaScript or TypeScript"),
}


def _source_family(path: str) -> str | None:
    """The language family of a source file by its extension, None for anything else."""
    lower = path.lower()
    if lower.endswith(".php"):
        return "php"
    if lower.endswith(".py"):
        return "python"
    if any(lower.endswith(ext) for ext in _JS_EXTENSIONS):
        return "js"
    return None


def _with_languages_seen_in_files(
    stacks: list[StackDetection], entries: list[AnalysisSetEntry]
) -> list[StackDetection]:
    """`stacks` (found from manifest files) plus the plain stack of every language that has files in
    the analysis set and no manifest. Without this a folder of source files with no manifest has "no
    language", and next to another language's manifest its engines are skipped as irrelevant.

    Only included files count, so a vendored or minified file never adds a language. The added
    stacks come after the manifest ones, which keep their order, and the entries are given their
    stack again from the longer list."""
    seen = Counter(family for e in entries if e.included and (family := _source_family(e.path)))
    known = {_STACK_FAMILY.get(sd.stack) for sd in stacks}
    added = [
        StackDetection(
            stack=_PLAIN_STACK[family][0],
            root=".",
            evidence=[f"{count} {_PLAIN_STACK[family][1]} file{'' if count == 1 else 's'}, no manifest file"],
            version=None,
        )
        for family, count in sorted(seen.items())
        if family not in known
    ]
    if not added:
        return stacks
    combined = [*stacks, *added]
    for e in entries:
        if e.included or e.stack is not None:
            e.stack = stack_for(e.path, combined)
    log.info("analysis_set.languages_without_manifest", stacks=[sd.stack.value for sd in added])
    return combined


def stack_for(path: str, stacks: list[StackDetection]) -> Stack | None:
    """Longest matching stack root wins. Ties broken by extension family, then input order."""
    candidates: list[StackDetection] = []
    best_len = -1
    for sd in stacks:
        root = sd.root
        matches = path == root or (root == "." and True) or path.startswith(root + "/")
        if not matches:
            continue
        length = 0 if root == "." else len(root)
        if length > best_len:
            best_len = length
            candidates = [sd]
        elif length == best_len:
            candidates.append(sd)

    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0].stack

    family = _family_for_path(path)
    if family:
        for sd in candidates:
            if _STACK_FAMILY.get(sd.stack) == family:
                return sd.stack
    return candidates[0].stack


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


# Reasons worth pruning the DIRECTORY-PROBE walk at — not a correctness requirement (every file still
# runs the exact same full, ordered exclude_specs match regardless of what triggered the prune, see
# _iter_all_files/_iter_pruned_subtree, so a nested override — storage/vendor/x.php -> vendor, or even
# .vscode/tests/foo.php -> tests, since **/tests/** sits earlier than the dotfile rules — still resolves
# correctly either way), just a heuristic for which directories are typically huge/uninteresting enough
# that it's not worth re-probing every nested one for its OWN prune-worthiness once the ancestor already
# matched. Exactly NO_DIGEST_REASONS minus the two content-based reasons (binary, too-large), which can
# only be decided by reading the file, not the directory name.
_PRUNE_SAFE_REASONS = frozenset(NO_DIGEST_REASONS - {ExclusionReason.BINARY, ExclusionReason.TOO_LARGE})

_PRUNE_PROBE_NAME = "__sastrike_prune_probe__"


def _prune_reason(
    rel_dir: str, exclude_specs: list[tuple[pathspec.PathSpec, ExclusionReason]]
) -> ExclusionReason | None:
    """First-matching-rule-wins reason for everything under `rel_dir` (posix, no trailing slash),
    probed the same way a real file under it would be matched — but only returned when that reason is
    prune-safe. A directory matched by a non-prune-safe rule (tests, locale, generated, …) returns
    None so the walk keeps descending and every file is matched individually, same as before."""
    probe = f"{rel_dir}/{_PRUNE_PROBE_NAME}"
    for spec, reason in exclude_specs:
        if spec.match_file(probe):
            return reason if reason in _PRUNE_SAFE_REASONS else None
    return None


def _iter_pruned_subtree(sub_root: Path) -> Iterator[Path]:
    """Every file under an already-pruned directory, deterministically ordered — a plain enumeration.
    Which exclusion reason ultimately applies is NOT decided here: a nested directory can still match
    an earlier, more specific rule than the one that triggered the prune (e.g. `storage/vendor/x.php`
    must resolve to `vendor`, not `storage`, since `**/vendor/**` sits earlier in `exclude_specs` than
    `**/storage/**`) — `build_analysis_set` runs the exact same full, ordered `exclude_specs` match
    (and symlink-escape check) on every file this yields as it does on any other file; this walk only
    skips re-probing every NESTED directory for its own prune-worthiness."""
    for dirpath, dirnames, filenames in os.walk(sub_root, followlinks=False):
        dirnames.sort()
        for filename in sorted(filenames):
            yield Path(dirpath) / filename


def _iter_all_files(
    root: Path, exclude_specs: list[tuple[pathspec.PathSpec, ExclusionReason]]
) -> Iterator[tuple[Path, bool]]:
    """Every file under root, deterministically ordered, paired with whether it sits inside a directory
    already known to be pruned (see below). Never descends into symlinked dirs.

    A directory that matches a structurally huge/irrelevant rule (vendor/node_modules, storage, build
    artifacts, dotfiles — `_PRUNE_SAFE_REASONS`) is pruned from THIS walk's `dirnames`: nested
    directories inside it are never each independently re-probed for their own prune-worthiness (a
    `node_modules/` with thousands of nested package directories costs one probe, not one per
    directory). Every file inside is still yielded (`pruned=True`) and still goes through the exact same
    `exclude_specs` match and symlink-escape handling as any other file in `build_analysis_set` — a
    nested override (`storage/vendor/x.php` -> `vendor`) and an escaping symlink under `vendor/` are
    both still caught correctly. Pruning only skips computing `language`/`stack`, which are meaningless
    for a file that's excluded either way.
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        keep: list[str] = []
        for name in dirnames:
            sub = Path(dirpath) / name
            # A symlinked directory is never explored either way (os.walk(root, followlinks=False)
            # never descends into one during ordinary recursion) — but _iter_pruned_subtree calls
            # os.walk(sub, ...) with `sub` AS THE ROOT, and followlinks=False doesn't restrain a walk's
            # own root, only symlinks it encounters while recursing. So a symlinked "vendor" would be
            # explored (and, if it escapes target_root, its files nominally re-parented under it) unless
            # excluded here — leave it in `keep`, matching what the outer walk already does with any
            # other symlinked directory (never entered, no entries for its contents at all).
            if sub.is_symlink():
                keep.append(name)
                continue
            rel_dir = sub.relative_to(root).as_posix()
            if _prune_reason(rel_dir, exclude_specs) is not None:
                for file_path in _iter_pruned_subtree(sub):
                    yield file_path, True
            else:
                keep.append(name)
        dirnames[:] = keep
        for filename in sorted(filenames):
            yield Path(dirpath) / filename, False


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(BINARY_SNIFF_BYTES)
    except OSError:
        return False
    return b"\x00" in chunk


def is_text_file_in_target(root: Path, rel_path: str) -> bool:
    """True when `rel_path` is a regular text file that really lives under `root`.

    The check for reading a file the analysis set left out (the secret scan does). Such an entry was
    not always sniffed for binary content, because the exclude rules are matched first, and it can be
    a link that points outside the target, which must never be followed."""
    try:
        resolved = (Path(root) / rel_path).resolve(strict=True)
        if not _is_within(resolved, Path(root).resolve()) or not resolved.is_file():
            return False
    except OSError:
        return False
    return not _is_binary(resolved)


def _digest_bytes(path: Path) -> str | None:
    """sha256 hex of the file's raw bytes, streamed. None if it can't be read."""
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(DIGEST_CHUNK_BYTES), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _digest_for(file_path: Path, reason: ExclusionReason | None, *, unsafe: bool) -> str | None:
    """Content digest for every entry except: symlinks that escape the target root (never followed,
    `unsafe=True`) and the structurally-huge/irrelevant NO_DIGEST_REASONS buckets."""
    if unsafe or reason in NO_DIGEST_REASONS:
        return None
    return _digest_bytes(file_path)


def _make_entry(
    path: str,
    size_bytes: int,
    language: Language,
    stack: Stack | None,
    included: bool,
    reason: ExclusionReason | None,
    digest: str | None = None,
) -> AnalysisSetEntry:
    return AnalysisSetEntry(
        path=path,
        size_bytes=size_bytes,
        language=language,
        stack=stack,
        included=included,
        reason=reason,
        est_tokens=_est_tokens(size_bytes),
        digest=digest,
    )


def secret_file_spec(patterns: list[str]) -> pathspec.PathSpec | None:
    """The matcher for `analysis_set.secret_files` (gitwildmatch, repo-relative posix paths) -- the ONE
    definition of "this is a secret file, its contents are never sent anywhere". Shared by
    `build_analysis_set` and anything else that must honour the same rule (e.g. `kb/export.py`)."""
    return pathspec.PathSpec.from_lines("gitwildmatch", patterns) if patterns else None


def is_secret_file(rel_path: str, patterns: list[str]) -> bool:
    """True if `rel_path` (relative to the target root) matches any `secret_files` pattern."""
    spec = secret_file_spec(patterns)
    return spec is not None and spec.match_file(Path(rel_path).as_posix())


def build_analysis_set(
    target: Target,
    cfg: AnalysisSetConfig,
    stacks: list[StackDetection],
    *,
    baseline: Baseline | None = None,
    mode: ScanMode = ScanMode.FULL,
) -> AnalysisSet:
    """Build the deterministic analysis set. In INCREMENTAL mode with a baseline, every digested entry
    gets `changed = (digest != baseline.digests.get(path))`; `changed_files`/`changed_tokens` are then
    computed over included & changed entries. In FULL mode (or INCREMENTAL with no baseline yet — a
    caller should normally have already resolved that down to FULL via `orchestrator.modes.resolve_scan_mode`,
    but this function stays defensive) every included entry counts as changed.
    """
    root = target.root
    exclude_specs = [
        (pathspec.PathSpec.from_lines("gitwildmatch", [rule.pattern]), rule.reason) for rule in cfg.exclude
    ]
    secret_spec = secret_file_spec(cfg.secret_files)

    entries: list[AnalysisSetEntry] = []

    for file_path, pruned in _iter_all_files(root, exclude_specs):
        rel = file_path.relative_to(root).as_posix()
        # A pruned-subtree file (see _iter_all_files) is excluded regardless of which specific rule
        # ends up matching below, so language/stack — only meaningful for an included file — are
        # skipped; every other check (symlink-escape, the full ordered exclude_specs match) below is
        # identical to a normal file's, so a nested override still resolves to the correct reason.
        language = Language.OTHER if pruned else language_for(rel, cfg)
        stack = None if pruned else stack_for(rel, stacks)

        if file_path.is_symlink():
            try:
                resolved = file_path.resolve(strict=False)
            except OSError:
                resolved = None
            if resolved is None or not resolved.exists() or not _is_within(resolved, root):
                try:
                    size_bytes = file_path.lstat().st_size
                except OSError:
                    size_bytes = 0
                entries.append(
                    _make_entry(rel, size_bytes, language, stack, False, ExclusionReason.USER_EXCLUDE)
                )
                continue

        try:
            size_bytes = file_path.stat().st_size
        except OSError:
            size_bytes = 0

        exclude_reason: ExclusionReason | None = None
        for spec, reason in exclude_specs:
            if spec.match_file(rel):
                exclude_reason = reason
                break
        if exclude_reason is not None:
            digest = _digest_for(file_path, exclude_reason, unsafe=False)
            entries.append(_make_entry(rel, size_bytes, language, stack, False, exclude_reason, digest))
            continue

        if secret_spec is not None and secret_spec.match_file(rel):
            digest = _digest_for(file_path, ExclusionReason.SECRET_FILE, unsafe=False)
            entries.append(_make_entry(rel, size_bytes, language, stack, False, ExclusionReason.SECRET_FILE, digest))
            continue

        if size_bytes > cfg.max_file_bytes:
            entries.append(_make_entry(rel, size_bytes, language, stack, False, ExclusionReason.TOO_LARGE))
            continue

        if _is_binary(file_path):
            entries.append(_make_entry(rel, size_bytes, language, stack, False, ExclusionReason.BINARY))
            continue

        if language == Language.OTHER:
            digest = _digest_for(file_path, ExclusionReason.USER_EXCLUDE, unsafe=False)
            entries.append(_make_entry(rel, size_bytes, language, stack, False, ExclusionReason.USER_EXCLUDE, digest))
            continue

        digest = _digest_for(file_path, None, unsafe=False)
        entries.append(_make_entry(rel, size_bytes, language, stack, True, None, digest))

    entries.sort(key=lambda e: e.path)
    stacks = _with_languages_seen_in_files(stacks, entries)

    effective_incremental = mode == ScanMode.INCREMENTAL and baseline is not None
    for e in entries:
        if effective_incremental and e.digest is not None:
            e.changed = baseline.digests.get(e.path) != e.digest
        else:
            e.changed = True

    included_entries = [e for e in entries if e.included]
    excluded_entries = [e for e in entries if not e.included]
    excluded_by_reason = Counter(e.reason.value for e in excluded_entries if e.reason is not None)
    changed_included = [e for e in included_entries if e.changed]

    aset = AnalysisSet(
        target_root=root.as_posix(),
        stacks=stacks,
        entries=entries,
        included_files=len(included_entries),
        included_bytes=sum(e.size_bytes for e in included_entries),
        included_tokens=sum(e.est_tokens for e in included_entries),
        excluded_files=len(excluded_entries),
        excluded_by_reason=dict(excluded_by_reason),
        rules_source="config/sastrike.yaml:analysis_set",
        mode=ScanMode.INCREMENTAL if effective_incremental else ScanMode.FULL,
        baseline_run_id=baseline.run_id if effective_incremental else None,
        changed_files=len(changed_included),
        changed_tokens=sum(e.est_tokens for e in changed_included),
    )
    log.info(
        "analysis_set.built",
        included=aset.included_files,
        excluded=aset.excluded_files,
        total=len(entries),
        mode=aset.mode.value,
        changed_files=aset.changed_files,
    )
    return aset


def iter_included(aset: AnalysisSet) -> Iterator[AnalysisSetEntry]:
    for entry in aset.entries:
        if entry.included:
            yield entry


def iter_changed(aset: AnalysisSet) -> Iterator[AnalysisSetEntry]:
    """Included AND changed entries — what an INCREMENTAL run actually re-sends to the AI. In FULL
    mode (or with no baseline) this is identical to `iter_included`."""
    for entry in aset.entries:
        if entry.included and entry.changed:
            yield entry
