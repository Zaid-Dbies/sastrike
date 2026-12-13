"""Runs the sastrike/php-tools Docker image. All PHP analysis tools (dump.php, blade.php, psalm,
phpstan, progpilot) execute ONLY inside this sandbox — never on the host. The target is mounted
read-only; `--network none` unless the caller explicitly asks for network (composer_install).

The target is treated as hostile: everything copied
from it into a container's input goes through `sastrike.safe_fs` (no symlink following, no `..`, no
special files, byte cap), composer `path` repositories outside the target are dropped from the staged
composer.json (and reported as coverage), and composer runs as the image's non-root user with
`--no-plugins --no-scripts`, never with the real target mounted."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sastrike.contracts.codeindex import CoverageEntry, CoverageStatus
from sastrike.contracts.index import Language, Stack
from sastrike.engine.php import spool as spool_mod
from sastrike.logging import get_logger
from sastrike.safe_fs import (
    DEFAULT_MAX_COPY_BYTES,
    CopyReport,
    UnsafePathError,
    confine,
    confined_copy,
    copy_tree_confined,
    read_out_dir,
    safe_read_bytes,
    write_text_nofollow,
)

log = get_logger(__name__)

_DEFAULT_TIMEOUT_S = 1800

# The non-root user created in docker/php-tools/Dockerfile (`useradd -u 10001 sastrike`). Every
# composer step runs as it; nothing in this module asks the container for root.
CONTAINER_USER = "10001:10001"
# composer.json / composer.lock of a real app are well under this; a crafted giant one is refused.
_COMPOSER_FILE_MAX_BYTES = 64 * 1024 * 1024
# Directories never staged from the target: we bring our own vendor/, and the rest is not analysis input.
_STAGE_EXCLUDE_DIRS = frozenset({"vendor", "node_modules", ".git"})
COMPOSER_PATH_REPO_OUTSIDE_TARGET = "composer-path-repo-outside-target"


def _repo_root() -> Path:
    # src/sastrike/engine/php/docker.py -> repo root is 4 parents up
    return Path(__file__).resolve().parents[4]


def _read_digest_marker(marker: Path, analysis_dir: Path) -> str | None:
    """The cached source digest, read no-follow and confined to `analysis_dir` — a directory the composer
    container writes, so a planted symlink there must never be read through."""
    data = safe_read_bytes(marker, analysis_dir, max_bytes=1024)
    return data.decode("utf-8", errors="replace").strip() if data is not None else None


def _sha256_file(path: Path) -> str | None:
    data = safe_read_bytes(path, path.parent, max_bytes=_COMPOSER_FILE_MAX_BYTES)
    return hashlib.sha256(data).hexdigest() if data is not None else None


# ---------------------------------------------------------------- composer project staging (host side)


@dataclass
class ComposerStaging:
    """What `stage_composer_project` put into a container's composer input dir."""

    dropped_repos: list[str] = field(default_factory=list)  # path-repo urls outside the target
    copy: CopyReport = field(default_factory=CopyReport)


def _load_composer_json(target_root: Path) -> tuple[str, dict]:
    raw = safe_read_bytes(Path(target_root) / "composer.json", target_root, max_bytes=_COMPOSER_FILE_MAX_BYTES)
    if raw is None:
        raise ValueError("composer.json is missing, not a regular file inside the target, or too large")
    text = raw.decode("utf-8", errors="replace")
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError("composer.json is not a JSON object")  # noqa: TRY004 - bad input, callers catch ValueError
    return text, doc


def _split_path_repos(doc: dict, target_root: Path) -> tuple[dict, list[str], list[str]]:
    """(composer.json with outside-target path repos removed, dropped urls, kept path-repo rel dirs).
    Every `type: path` url is resolved relative to composer.json's directory (the target root) through
    `safe_fs.confine`; anything it refuses (`..`, absolute, or a symlink out of the target) is dropped."""
    repos = doc.get("repositories")
    if isinstance(repos, dict):
        items = list(repos.items())
    elif isinstance(repos, list):
        items = list(enumerate(repos))
    else:
        return doc, [], []

    kept: list[tuple[Any, Any]] = []
    dropped: list[str] = []
    path_dirs: list[str] = []
    root_resolved = Path(target_root).resolve()
    for key, repo in items:
        if not (isinstance(repo, dict) and repo.get("type") == "path"):
            kept.append((key, repo))
            continue
        url = repo.get("url")
        try:
            if not isinstance(url, str):
                raise UnsafePathError(f"non-string path repo url: {url!r}")
            resolved = confine(root_resolved, url)
        except UnsafePathError as exc:
            dropped.append(str(url))
            log.warning("php.docker.path_repo_outside_target", url=str(url), reason=str(exc))
            continue
        kept.append((key, repo))
        if resolved.is_dir():
            path_dirs.append(resolved.relative_to(root_resolved).as_posix())

    if not dropped:
        return doc, [], path_dirs
    new_doc = dict(doc)
    new_doc["repositories"] = dict(kept) if isinstance(repos, dict) else [r for _, r in kept]
    return new_doc, dropped, path_dirs


def stage_composer_project(
    target_root: Path, stage_dir: Path, *, max_bytes: int = DEFAULT_MAX_COPY_BYTES
) -> ComposerStaging:
    """Build a composer project in `stage_dir` (a disposable cache dir) from the target: composer.json
    (minus any `path` repository outside the target), composer.lock, and the contents of every kept
    path repository -- copied with `safe_fs.confined_copy`, so symlinks are skipped (never followed),
    special files are skipped, and nothing lands outside `stage_dir`. Raises ValueError if the target's
    composer.json cannot be read or parsed. This is everything the composer container gets to see."""
    target_root = Path(target_root)
    stage_dir = Path(stage_dir)
    text, doc = _load_composer_json(target_root)
    staged_doc, dropped, path_dirs = _split_path_repos(doc, target_root)

    stage_dir.mkdir(parents=True, exist_ok=True)
    write_text_nofollow(stage_dir / "composer.json", text if not dropped else json.dumps(staged_doc, indent=4) + "\n")

    report = confined_copy(target_root, stage_dir, ["composer.lock"] if (target_root / "composer.lock").is_file() else [], max_bytes)
    for rel_dir in path_dirs:
        sub = copy_tree_confined(
            target_root, stage_dir, rel_dir, exclude_dirs=_STAGE_EXCLUDE_DIRS, max_bytes=max_bytes - report.bytes_copied
        )
        report.copied += sub.copied
        report.skipped += sub.skipped
        report.bytes_copied += sub.bytes_copied
    if report.skipped:
        log.warning("php.docker.stage_skipped_entries", count=len(report.skipped), sample=report.skipped[:5])
    return ComposerStaging(dropped_repos=dropped, copy=report)


def composer_path_repo_coverage(target_root: Path, stack: Stack | None) -> list[CoverageEntry]:
    """One SKIPPED coverage entry per composer `path` repository the staging dropped (outside the
    target). Pure function of composer.json, so it is reported even when the analysis vendor is cached."""
    try:
        _text, doc = _load_composer_json(Path(target_root))
    except (ValueError, OSError):
        return []
    _doc, dropped, _dirs = _split_path_repos(doc, Path(target_root))
    return [
        CoverageEntry(
            path=f"composer.json#repositories:{url}",
            language=Language.JSON,
            stack=stack,
            status=CoverageStatus.SKIPPED,
            reason=COMPOSER_PATH_REPO_OUTSIDE_TARGET,
        )
        for url in dropped
    ]


def _copy_target_tree(target_root: Path, dest: Path, *, max_bytes: int = DEFAULT_MAX_COPY_BYTES) -> None:
    """The target (minus vendor/, node_modules/, .git/) into `dest` through `copy_tree_confined`:
    real directories (empty ones too) and regular files only, symlinks and special files skipped,
    total bytes capped."""
    report = copy_tree_confined(target_root, dest, exclude_dirs=_STAGE_EXCLUDE_DIRS, max_bytes=max_bytes)
    if report.skipped:
        log.warning("php.docker.target_copy_skipped_entries", count=len(report.skipped), sample=report.skipped[:5])


async def _remove_graft_dir(graft_dir: Path) -> None:
    """Delete a per-run vendor-graft copy. Docker Desktop can release the bind mount a moment after
    `docker run` returns (seen once live: the dir survived one rmtree), so retry briefly."""
    for _ in range(5):
        await asyncio.to_thread(shutil.rmtree, graft_dir, True)
        if not graft_dir.exists():
            return
        await asyncio.sleep(0.2)
    log.warning("php.docker.graft_copy_not_removed", path=str(graft_dir))


# ------------------------------------------------------------------ worker mode (Docker Compose)
# The tools run in a container that is already up (see engine/php/spool.py), so nothing is mounted:
# what a job needs is copied into its folder on the shared volume and the results are copied back.

_JOB_TARGET_EXCLUDE = frozenset({"node_modules", ".git"})


def _copy_tree_links(src: Path, dst: Path) -> None:
    """Copy a tree that Sastrike or its composer step wrote: directories and regular files are copied,
    symlinks are recreated as symlinks (never followed), anything else (FIFOs, devices) is skipped."""
    src, dst = Path(src), Path(dst)
    if src.is_symlink() or not src.is_dir():
        raise OSError(f"refusing to copy {src}: a symlink or not a directory")
    dst.mkdir(parents=True, exist_ok=True)
    stack = [(src, dst)]
    while stack:
        cur_src, cur_dst = stack.pop()
        with os.scandir(cur_src) as entries:
            for entry in entries:
                out = cur_dst / entry.name
                if entry.is_symlink():
                    os.symlink(os.readlink(entry.path), out)
                elif entry.is_dir(follow_symlinks=False):
                    out.mkdir(exist_ok=True)
                    stack.append((Path(entry.path), out))
                elif entry.is_file(follow_symlinks=False):
                    shutil.copy(entry.path, out, follow_symlinks=False)  # keeps the executable bit


def _stage_job_target(target_root: Path, cache_dir: Path, dest: Path, target_writable: bool) -> None:
    """The code a tools job will see as /target. Our own prepared copy (`target_writable`) is copied
    as it is; the real target goes through the confined copy, and the downloaded packages are added
    when the project ships none (the `docker run` path's vendor graft)."""
    if target_writable:
        _copy_tree_links(target_root, dest)
        return
    report = copy_tree_confined(target_root, dest, exclude_dirs=_JOB_TARGET_EXCLUDE)
    if report.skipped:
        log.warning("php.worker.target_copy_skipped_entries", count=len(report.skipped), sample=report.skipped[:5])
    target_vendor = target_root / "vendor"
    vendor_cache = cache_dir / "vendor"
    if not target_vendor.exists() and not target_vendor.is_symlink() and vendor_cache.is_dir():
        _copy_tree_links(vendor_cache, dest / "vendor")


def _collect_job_out(job_out: Path, out_dir: Path) -> None:
    """Bring a job's output folder back: regular files only (a symlink or special file the tool left
    there is refused by `read_out_dir`), each written beside its destination and moved into place."""
    job_out, out_dir = Path(job_out), Path(out_dir)
    for src in read_out_dir(job_out):
        rel = src.relative_to(job_out)
        dest = out_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.is_symlink() or dest.is_dir():
            continue
        tmp = dest.with_name(f".{dest.name}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            shutil.copyfile(src, tmp, follow_symlinks=False)
            os.replace(tmp, dest)
        finally:
            with contextlib.suppress(OSError):
                tmp.unlink()


def _replace_tree(src: Path, dst: Path) -> None:
    """Make `dst` a copy of `src` (links kept as links), replacing what was there."""
    if dst.is_symlink():
        dst.unlink()
    elif dst.exists():
        shutil.rmtree(dst)
    _copy_tree_links(src, dst)


def _composer_cmd(work_dir: Path, image: str, composer_args: list[str], extra_mounts: list[str] | None = None) -> list[str]:
    """`docker run` for one composer step: only the scratch `work_dir` is mounted (read-write, it is
    ours), never the target; runs as the image's non-root user; plugins and scripts are off."""
    cmd = ["docker", "run", "--rm", "-v", f"{work_dir}:/work"]
    for m in extra_mounts or []:
        cmd += ["-v", m]
    cmd += ["-w", "/work", "--user", CONTAINER_USER, image, "composer", *composer_args, "--no-plugins", "--no-scripts"]
    return cmd


# Keyed by resolved cache_dir path so concurrent adapters (psalm + phpstan, run in the same
# "scanner" wave by index/builder.py) preparing an analysis vendor for the SAME target serialize
# instead of racing two `composer install`/`composer require` processes against one directory.
# Module-level (not a PhpToolbox attribute) because a fresh PhpToolbox is constructed per adapter
# call (see engine/php/psalm.py's/_toolbox()), so instance-level locks would never actually share.
_vendor_prep_locks: dict[str, asyncio.Lock] = {}


def _vendor_prep_lock(cache_dir: Path) -> asyncio.Lock:
    key = str(Path(cache_dir).resolve())
    lock = _vendor_prep_locks.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _vendor_prep_locks[key] = lock
    return lock




def fallback_note(tool: str, reason: str) -> str:
    """One sentence for the scan record when a tool could not use the project's own packages and ran
    with the tools bundled in the image instead. That is the normal outcome for an older project (an
    old Laravel or PHP version cannot be combined with current analysis tools), not a failure, so the
    note says what happened and gives the first concrete reason, without the whole composer log."""
    base = f"{tool} ran with its bundled tools. This project's own packages could not be installed next to the analysis tools."
    first = ""
    for line in (reason or "").splitlines():
        line = line.strip()
        if line.startswith("- "):
            first = line[2:].strip()
            break
    if not first:
        return base
    if len(first) > 220:
        first = first[:217].rstrip() + "…"
    return f"{base} First reason given: {first}"


def ensure_classmap_dirs(work_dir: Path) -> list[str]:
    """Create, empty, the classmap folders a project's composer.json names (Laravel's own default lists
    "database/seeds" and "database/factories").

    Only composer.json and composer.lock are staged into the scratch folder where the analysis packages
    are installed, never the project's own code. Composer still tries to scan those folders when it
    writes the autoloader and stops with "Could not scan for classes inside …" when one is missing,
    which took Psalm and PHPStan out of the scan. An empty folder is all it needs.

    The names come from the scanned project, so they are untrusted: only paths that stay inside
    `work_dir` are created, an entry with a file extension is taken to be a file and skipped, and
    nothing is created through a symlink. Returns the folders it made (POSIX, relative)."""
    try:
        data = json.loads((Path(work_dir) / "composer.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    made: list[str] = []
    root = Path(work_dir).resolve()
    for section in ("autoload", "autoload-dev"):
        block = data.get(section)
        entries = block.get("classmap") if isinstance(block, dict) else None
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, str) or not entry.strip() or Path(entry).suffix:
                continue
            try:
                target = confine(root, entry)
            except UnsafePathError:
                continue
            # `confine` resolves symlinks, so a planted link pointing outside is already refused; this
            # also refuses a link that points somewhere else inside the folder.
            walk = root
            through_link = False
            for part in target.relative_to(root).parts:
                walk = walk / part
                if walk.is_symlink():
                    through_link = True
                    break
            if through_link or target.exists():
                continue
            target.mkdir(parents=True, exist_ok=True)
            made.append(target.relative_to(root).as_posix())
    return sorted(set(made))


class PhpToolbox:
    """Thin wrapper around `docker run` for the sastrike/php-tools image."""

    def __init__(self, image: str, docker_cfg: dict[str, Any] | None = None) -> None:
        self.image = image
        self.docker_cfg = docker_cfg or {}
        self._version_cache: dict[str, str | None] = {}

    # ---------------------------------------------------------------- availability

    def available(self) -> tuple[bool, str]:
        """(ok, version-or-reason). Never raises. Does NOT build the image."""
        tools = spool_mod.tools_spool()
        if tools is not None:
            return tools.alive()
        try:
            r = subprocess.run(
                ["docker", "version", "--format", "{{.Server.Version}}"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except FileNotFoundError:
            return False, "docker CLI not found on PATH"
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"docker daemon did not respond: {exc}"
        if r.returncode != 0:
            return False, f"docker daemon not available: {(r.stderr or '').strip()[:200]}"

        try:
            r2 = subprocess.run(
                ["docker", "image", "inspect", self.image],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"could not inspect image {self.image}: {exc}"
        if r2.returncode != 0:
            return False, f"image not present: {self.image} (run `sastrike engines install` or docker build -f docker/php-tools/Dockerfile .)"
        return True, f"docker {r.stdout.strip()}, image {self.image} present"

    async def ensure_image(self, build: bool = False) -> tuple[bool, str]:
        """If the image is missing and build=True, build it from docker/php-tools/Dockerfile
        using the repo root as context. Never builds implicitly — the caller opts in."""
        ok, msg = self.available()
        if ok or not build or spool_mod.worker_mode():
            return ok, msg

        repo_root = _repo_root()
        dockerfile = repo_root / "docker" / "php-tools" / "Dockerfile"
        if not dockerfile.exists():
            return False, f"Dockerfile not found at {dockerfile}"

        log.info("php.docker.build_start", image=self.image)
        proc = await asyncio.create_subprocess_exec(
            "docker",
            "build",
            "-t",
            self.image,
            "-f",
            str(dockerfile),
            str(repo_root),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        assert proc.stdout is not None
        tail: list[str] = []
        async for line in proc.stdout:
            tail.append(line.decode(errors="replace"))
            tail = tail[-50:]
        rc = await proc.wait()
        if rc != 0:
            return False, "docker build failed:\n" + "".join(tail)
        log.info("php.docker.build_done", image=self.image)
        return self.available()

    # ---------------------------------------------------------------- run

    async def run(
        self,
        args: list[str],
        *,
        target_root: Path,
        out_dir: Path,
        cache_dir: Path,
        network: bool = False,
        timeout_s: int = _DEFAULT_TIMEOUT_S,
        env: dict[str, str] | None = None,
        target_writable: bool = False,
    ) -> tuple[int, str, str]:
        """`docker run --rm --user 10001:10001 [--network none] --cpus/--memory -v target:/target:ro
        -v out:/out image args`. Returns (exit_code, stdout, stderr). Never raises; a timeout yields
        exit_code=-1.

        Vendor graft (target has no vendor/, cache_dir/vendor exists): the real target is NEVER
        mounted. A disposable per-call copy of it (`_copy_target_tree`, under cache_dir/graft/) is
        mounted instead, with cache_dir/vendor mounted read-only at /target/vendor, and the copy is
        deleted after the run.

        `target_writable=True`: mount `/target` without `:ro`. Only ever pass this for a
        `target_root` that is ALREADY a disposable cache_dir copy (`prepare_analysis_target`'s
        target-copy), never for the real target. It exists because Larastan/psalm/
        plugin-laravel's app-bootstrap genuinely needs to write to `bootstrap/cache/` — verified
        via a real `sastrike index` run: `Error: The /target/bootstrap/cache
        directory must be present and writable.` A read-only mount cannot satisfy that, same
        underlying "Docker mount can't give this tool what it needs" class of issue as the
        vendor-graft limitation below, just a different manifestation."""
        out_dir.mkdir(parents=True, exist_ok=True)
        target_root = Path(target_root)
        cache_dir = Path(cache_dir)
        tools = spool_mod.tools_spool()
        if tools is not None:
            # No network in that container at all, so `network` has nothing to switch on.
            return await self._run_in_worker(tools, args, target_root, out_dir, cache_dir, timeout_s, env, target_writable)

        # A stable, unique container name so a timeout can `docker kill` the CONTAINER itself, not
        # just the local `docker run` CLI process — killing the CLI process alone leaves the
        # detached container running to completion in the daemon (a real leak, caught while
        # profiling psalm/progpilot timeouts against a large target).
        container_name = f"sastrike-php-{uuid.uuid4().hex[:12]}"

        cmd = ["docker", "run", "--rm", "--name", container_name, "--user", CONTAINER_USER]
        if not network:
            cmd += ["--network", "none"]
        cmd += ["--cpus", str(self.docker_cfg.get("cpus", 2))]
        cmd += ["--memory", str(self.docker_cfg.get("memory", "2g"))]

        vendor_cache = cache_dir / "vendor"
        target_vendor = target_root / "vendor"
        needs_vendor_graft = (
            not target_writable and not target_vendor.exists() and not target_vendor.is_symlink() and vendor_cache.is_dir()
        )

        # Docker Desktop for Mac (virtiofs) cannot create the /target/vendor mountpoint inside a
        # read-only bind mount when vendor/ does not exist on the host source ("mkdirat
        # .../target/vendor: read-only file system"), and we never write into the real
        # target. So the graft runs against a disposable copy we own: the vendor/ mountpoint is
        # created in the copy, cache/vendor is mounted read-only onto it, and the copy is writable
        # (like `target_writable`: a booted Laravel app writes bootstrap/cache/) because it is ours.
        graft_dir: Path | None = None
        if needs_vendor_graft:
            graft_dir = cache_dir / "graft" / uuid.uuid4().hex[:12]
            try:
                await asyncio.to_thread(_copy_target_tree, target_root, graft_dir)
                (graft_dir / "vendor").mkdir(exist_ok=True)
            except OSError as exc:
                shutil.rmtree(graft_dir, ignore_errors=True)
                return -1, "", f"could not prepare vendor-graft copy of the target: {exc}"
            cmd += ["-v", f"{graft_dir}:/target"]
            cmd += ["-v", f"{vendor_cache}:/target/vendor:ro"]
            log.info("php.docker.vendor_graft_copy", target=str(target_root))
        elif target_writable:
            cmd += ["-v", f"{target_root}:/target"]
        else:
            cmd += ["-v", f"{target_root}:/target:ro"]

        cmd += ["-v", f"{out_dir}:/out"]

        for k, v in (env or {}).items():
            cmd += ["-e", f"{k}={v}"]
        cmd += [self.image, *args]

        log.debug("php.docker.run", args=args, network=network, timeout_s=timeout_s)
        try:
            return await self._launch(cmd, container_name, args, timeout_s)
        finally:
            if graft_dir is not None:
                await _remove_graft_dir(graft_dir)

    async def _run_in_worker(
        self, tools: spool_mod.Spool, args: list[str], target_root: Path, out_dir: Path, cache_dir: Path,
        timeout_s: int, env: dict[str, str] | None, target_writable: bool,
    ) -> tuple[int, str, str]:
        """run() when the tools container is already up: a copy of the code and of the output folder
        go into the job's folder, the tool runs there, and the output is copied back."""
        alive, why = tools.alive()
        if not alive:
            return -1, "", why
        job_id, job_dir = tools.new_job()
        try:
            try:
                # cache_dir/target-copy and cache_dir/vendor are rebuilt under this lock by whichever
                # tool gets there first (psalm and phpstan run side by side); copy them under it too.
                async with _vendor_prep_lock(cache_dir):
                    await asyncio.to_thread(_stage_job_target, target_root, cache_dir, job_dir / "target", target_writable)
                await asyncio.to_thread(copy_tree_confined, out_dir, job_dir / "out")
            except (OSError, UnsafePathError) as exc:
                return -1, "", f"could not prepare the code for the PHP tools: {exc}"
            log.debug("php.worker.run", args=args, timeout_s=timeout_s)
            code, out, err = await tools.run(
                job_id, args, links={"target": "target", "out": "out"}, env=env, timeout_s=timeout_s
            )
            await asyncio.to_thread(_collect_job_out, job_dir / "out", out_dir)
            return code, out, err
        finally:
            await asyncio.to_thread(tools.remove_job, job_id)

    async def _composer(
        self, work_dir: Path, composer_args: list[str], *, timeout_s: int, name_prefix: str, vendor_dir: Path | None = None,
    ) -> tuple[int, str, str]:
        """One composer step over the scratch `work_dir` (never the target), plugins and scripts off.
        `vendor_dir`, when given, is where the installed vendor/ ends up instead of `work_dir/vendor`."""
        composer = spool_mod.composer_spool()
        if spool_mod.worker_mode():
            if composer is None:
                return -1, "", "the package download container is not set up (SASTRIKE_PHP_COMPOSER)"
            return await self._composer_in_worker(composer, work_dir, composer_args, timeout_s, vendor_dir)
        cmd = _composer_cmd(
            work_dir, self.image, composer_args,
            extra_mounts=[f"{vendor_dir}:/work/vendor"] if vendor_dir is not None else None,
        )
        return await self._exec(cmd, timeout_s=timeout_s, name_prefix=name_prefix)

    async def _composer_in_worker(
        self, composer: spool_mod.Spool, work_dir: Path, composer_args: list[str], timeout_s: int, vendor_dir: Path | None,
    ) -> tuple[int, str, str]:
        alive, why = composer.alive()
        if not alive:
            return -1, "", why.replace("PHP tools container", "package download container")
        job_id, job_dir = composer.new_job()
        work = job_dir / "work"
        try:
            try:
                await asyncio.to_thread(_copy_tree_links, work_dir, work)
            except OSError as exc:
                return -1, "", f"could not stage the composer project: {exc}"
            code, out, err = await composer.run(
                job_id, ["composer", *composer_args, "--no-plugins", "--no-scripts"],
                links={"work": "work"}, cwd="/work", timeout_s=timeout_s,
            )
            if code == 0:
                try:
                    if vendor_dir is not None:
                        await asyncio.to_thread(_replace_tree, work / "vendor", vendor_dir)
                    else:
                        await asyncio.to_thread(_replace_tree, work, work_dir)
                except OSError as exc:
                    return -1, out, f"could not copy the downloaded packages back: {exc}"
            return code, out, err
        finally:
            await asyncio.to_thread(composer.remove_job, job_id)

    async def _launch(
        self, cmd: list[str], container_name: str, args: list[str], timeout_s: int
    ) -> tuple[int, str, str]:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
        except OSError as exc:
            return -1, "", f"failed to launch docker: {exc}"

        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        except TimeoutError:
            await self._kill_container(container_name)
            proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()
            return -1, "", f"timed out after {timeout_s}s running: {' '.join(args)}"

        return proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")

    async def _kill_container(self, name: str) -> None:
        """Best-effort `docker kill` of a named container on timeout — see the comment in run()."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker", "kill", name, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL
            )
            await asyncio.wait_for(proc.wait(), timeout=10)
        except Exception as exc:  # noqa: BLE001 - best-effort cleanup, never fail the caller
            log.warning("php.docker.kill_failed", container=name, error=str(exc))

    async def _exec(self, cmd: list[str], *, timeout_s: int, name_prefix: str = "sastrike-php") -> tuple[int, str, str]:
        """Shared subprocess-exec + timeout + container-kill-on-timeout plumbing for the ad-hoc
        `docker run` invocations below (composer install/require) that don't go through run()'s
        mount-selection logic. `cmd` must already be the full argv; a `--name <generated>` is
        inserted right after `docker run` so a timeout can `docker kill` the container itself."""
        container_name = f"{name_prefix}-{uuid.uuid4().hex[:12]}"
        assert cmd[:2] == ["docker", "run"]
        cmd = [*cmd[:2], "--name", container_name, *cmd[2:]]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
        except OSError as exc:
            return -1, "", f"failed to launch docker: {exc}"
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        except TimeoutError:
            await self._kill_container(container_name)
            proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()
            return -1, "", f"timed out after {timeout_s}s running: {' '.join(cmd)}"
        return proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")

    def _composer_install_gate(self) -> tuple[bool, str]:
        """Shared `docker.allow_composer_install` (ask|always|never) gate for every network-ON
        composer step (composer_install, prepare_analysis_vendor). 'ask' never prompts itself —
        it returns a sentinel error the CLI recognizes and prompts the human for."""
        allow = self.docker_cfg.get("allow_composer_install", "ask")
        if allow == "never":
            return False, "vendor missing; composer install disabled (docker.allow_composer_install=never)"
        if allow == "ask":
            return False, "vendor missing; composer install needs approval"
        return True, "ok"

    # ---------------------------------------------------------------- composer install (network ON, explicit)

    async def composer_install(
        self, target_root: Path, cache_dir: Path, *, timeout_s: int = 600
    ) -> tuple[int, str, str]:
        """`composer install --no-plugins --no-scripts --no-dev --no-interaction --prefer-dist` with
        network ON, as the image's non-root user, against a staged copy of the target's composer
        files (`stage_composer_project`), writing vendor/ into cache_dir/vendor (the target tree itself
        is never mounted). Gated by
        config `docker.allow_composer_install` (ask|always|never): 'ask' returns a sentinel error —
        this adapter never prompts; the CLI does."""
        allowed, reason = self._composer_install_gate()
        if not allowed:
            return -1, "", reason

        target_root = Path(target_root)
        cache_dir = Path(cache_dir)
        vendor_cache = cache_dir / "vendor"
        vendor_cache.mkdir(parents=True, exist_ok=True)

        # The real target is never mounted: its composer.json/lock (+ in-target path repos) are
        # staged into a scratch dir, and composer writes vendor/ into the cache through a nested
        # mount of cache_dir/vendor at /work/vendor.
        work_dir = cache_dir / "composer-install"
        try:
            await asyncio.to_thread(stage_composer_project, target_root, work_dir)
        except (ValueError, OSError) as exc:
            return -1, "", f"could not stage composer project: {exc}"
        (work_dir / "vendor").mkdir(exist_ok=True)
        log.info("php.docker.composer_install", target=str(target_root), network=True)
        return await self._composer(
            work_dir,
            [
                "install", "--no-dev", "--no-interaction", "--prefer-dist",
                # Static analysis never executes the target's code, so a missing PHP extension the
                # target would need at *runtime* (gd, exif, imagick, …) must not block getting the
                # vendor/ autoload tree Psalm/PHPStan need for type resolution. The image ships the
                # common ones (gd, exif — see Dockerfile); this is the safety net for the rest.
                "--ignore-platform-reqs",
            ],
            timeout_s=timeout_s, name_prefix="sastrike-php-composer", vendor_dir=vendor_cache,
        )

    # ---------------------------------------------------------------- target-compatible analysis vendor
    # (psalm/plugin-laravel + larastan, resolved against the TARGET's own composer.json/lock —
    # see docker/php-tools/README.md "target-vendor strategy" for the full writeup of why the
    # globally-`composer global require`d plugins crash on an arbitrary target's Laravel version.)

    async def prepare_analysis_vendor(
        self, target_root: Path, cache_dir: Path, *, timeout_s: int = 900
    ) -> tuple[bool, str, Path | None]:
        """Build cache_dir/vendor-analysis/: a throwaway composer project seeded with the TARGET's
        own composer.json/composer.lock (+ any local `path` repositories it references), then
        `composer install` (the target's real deps) followed by `composer require --dev
        --with-all-dependencies psalm/plugin-laravel larastan/larastan vimeo/psalm phpstan/phpstan`
        so Composer's solver picks psalm/phpstan/plugin versions actually compatible with the
        target's pinned Laravel version — instead of whatever got `composer global require`d once
        at image-build time. Gated identically to composer_install (network ON, `docker.
        allow_composer_install`). Returns (ok, message, path-to-vendor-analysis-dir-or-None).

        Idempotent across runs: cache_dir persists per-target (see EngineContext.cache_dir), so a
        digest of the target's composer.lock (falling back to composer.json) is stamped next to
        the installed vendor/; an unchanged digest skips both composer calls entirely on later
        runs — this matters a lot given `composer require --with-all-dependencies` alone measured
        ~30-60s even on a small app."""
        allowed, reason = self._composer_install_gate()
        if not allowed:
            return False, reason, None

        target_root = Path(target_root)
        cache_dir = Path(cache_dir)
        composer_json = target_root / "composer.json"
        if not composer_json.is_file():
            return False, "target has no composer.json", None

        analysis_dir = cache_dir / "vendor-analysis"

        def _cached() -> tuple[bool, str, Path | None] | None:
            digest_marker = analysis_dir / ".sastrike-source-digest"
            source = target_root / "composer.lock" if (target_root / "composer.lock").is_file() else composer_json
            digest = _sha256_file(source)
            if (
                digest
                and _read_digest_marker(digest_marker, analysis_dir) == digest
                and (analysis_dir / "vendor" / "bin" / "psalm").exists()
            ):
                return True, "cached (composer.lock/json unchanged)", analysis_dir
            return None

        cached = _cached()
        if cached is not None:
            return cached

        # psalm AND phpstan (independent adapters, same "scanner" wave — see index/builder.py's
        # topological scheduling) both call this for the same target concurrently; without a lock
        # two `composer install`/`composer require` processes race on the SAME analysis_dir, which
        # is unsafe (observed as two `sastrike-php-vendoranalysis-*` containers running at once
        # against one target during testing). Serialize per
        # cache_dir; the second caller re-checks the cache after acquiring the lock instead of
        # redoing the work.
        async with _vendor_prep_lock(cache_dir):
            cached = _cached()
            if cached is not None:
                return cached
            return await self._prepare_analysis_vendor_locked(
                target_root, cache_dir, composer_json, analysis_dir, timeout_s=timeout_s
            )

    async def _prepare_analysis_vendor_locked(
        self, target_root: Path, cache_dir: Path, composer_json: Path, analysis_dir: Path, *, timeout_s: int
    ) -> tuple[bool, str, Path | None]:
        source_for_digest = target_root / "composer.lock" if (target_root / "composer.lock").is_file() else composer_json
        current_digest = _sha256_file(source_for_digest)
        digest_marker = analysis_dir / ".sastrike-source-digest"

        try:
            staging = await asyncio.to_thread(stage_composer_project, target_root, analysis_dir)
        except (ValueError, OSError) as exc:
            return False, f"could not stage target composer.json: {exc}", None
        if staging.dropped_repos:
            log.warning("php.docker.path_repos_dropped", urls=staging.dropped_repos)
        made = await asyncio.to_thread(ensure_classmap_dirs, analysis_dir)
        if made:
            log.info("php.docker.classmap_dirs_created", dirs=made)

        log.info("php.docker.prepare_analysis_vendor.install", target=str(target_root), network=True)
        rc, out, err = await self._composer(
            analysis_dir, ["install", "--no-interaction", "--prefer-dist", "--ignore-platform-reqs"],
            timeout_s=timeout_s, name_prefix="sastrike-php-vendoranalysis",
        )
        if rc != 0:
            return False, f"composer install (analysis vendor) failed: {(err or out)[:1500]}", None

        log.info("php.docker.prepare_analysis_vendor.require", target=str(target_root), network=True)
        rc2, out2, err2 = await self._composer(
            analysis_dir,
            [
                "require", "--dev", "--no-interaction", "--with-all-dependencies",
                "psalm/plugin-laravel:^3", "larastan/larastan:^3", "vimeo/psalm:^6", "phpstan/phpstan:^2",
            ],
            timeout_s=timeout_s, name_prefix="sastrike-php-vendoranalysis",
        )
        if rc2 != 0:
            return False, f"composer require (analysis tools) failed: {(err2 or out2)[:1500]}", None

        if current_digest:
            write_text_nofollow(digest_marker, current_digest)
        return True, "ok", analysis_dir

    def prepare_target_copy(
        self, target_root: Path, cache_dir: Path, vendor_analysis_dir: Path, *, max_bytes: int = DEFAULT_MAX_COPY_BYTES
    ) -> Path:
        """Host-side copy of the target into cache_dir/target-copy with the target-compatible
        analysis vendor/ swapped in, then mounted as a single ordinary (non-nested) bind mount —
        this sidesteps the Docker-Desktop-for-Mac nested-readonly-mount limitation in run()
        entirely (see docker/php-tools/README.md) — a "read-only
        overlay copy" fallback. Rebuilt every call (no incremental diffing) for correctness over
        speed; `vendor/`, `node_modules/` and `.git/` are excluded (we bring our own vendor).
        `bootstrap/cache/` and `storage/` are DELIBERATELY kept — Larastan/psalm-plugin-laravel's
        app-bootstrap genuinely needs to write there (verified: `Error: The /target/bootstrap/cache
        directory must be present and writable.` when it was excluded and mounted read-only). This
        copy is DISPOSABLE cache-dir scratch, not the real target, so
        `PhpToolbox.run(..., target_writable=True)` is used for it — see that flag's docstring.

        The target half goes through `safe_fs.confined_copy`: only regular files, symlinks skipped
        (e.g. Laravel's `public/storage -> storage/app/public`, unused by static analysis) rather than
        followed, FIFOs/devices skipped, total bytes capped at `max_bytes`. The vendor half was
        written by our own composer container; it is copied with symlinks preserved AS symlinks
        (composer's path-repo links), never dereferenced on the host."""
        target_root = Path(target_root)
        target_copy = Path(cache_dir) / "target-copy"
        if target_copy.is_symlink():
            target_copy.unlink()
        elif target_copy.exists():
            shutil.rmtree(target_copy)
        _copy_target_tree(target_root, target_copy, max_bytes=max_bytes)
        vendor_dst = target_copy / "vendor"
        if vendor_dst.exists() or vendor_dst.is_symlink():
            if vendor_dst.is_symlink():
                vendor_dst.unlink()
            else:
                shutil.rmtree(vendor_dst)
        vendor_src = Path(vendor_analysis_dir) / "vendor"
        if vendor_src.is_symlink() or not vendor_src.is_dir():
            # Written by the composer container: copytree(symlinks=True) preserves links BELOW the root
            # but follows a top-level one, which could point anywhere on the host. Refuse; the caller
            # reports it as the adapters' unavailability reason (coverage note).
            log.warning("php.docker.vendor_dir_refused", path=str(vendor_src), symlink=vendor_src.is_symlink())
            raise OSError(f"refusing analysis vendor dir {vendor_src}: a symlink or not a directory")
        shutil.copytree(vendor_src, vendor_dst, symlinks=True)
        return target_copy

    async def prepare_analysis_target(
        self, target_root: Path, cache_dir: Path, *, timeout_s: int = 900
    ) -> tuple[bool, str, Path | None]:
        """The full target-vendor strategy in one call: `prepare_analysis_vendor` (composer
        install + require, network ON, gated, cached, internally lock-protected) then
        `prepare_target_copy` (host-side, no network — protected here by the SAME per-cache_dir
        lock, acquired separately/sequentially so this never nests two acquires of one
        non-reentrant asyncio.Lock). psalm.py and phpstan.py both call THIS (not the two
        lower-level methods separately): calling `prepare_target_copy` on its own from two
        concurrent scanners races on the SAME cache_dir/target-copy directory just like
        prepare_analysis_vendor's composer calls do on vendor-analysis/ — verified as `[Errno 66]
        Directory not empty` crashing PHPStan's adapter outright when psalm and phpstan (same
        "scanner" wave) both rebuilt it at once. Never raises; a copytree failure is caught and
        reported like any other unavailability reason. Returns (ok, message, target-copy-or-None)."""
        ok, msg, analysis_dir = await self.prepare_analysis_vendor(target_root, cache_dir, timeout_s=timeout_s)
        if not ok or analysis_dir is None:
            return False, msg, None
        async with _vendor_prep_lock(cache_dir):
            try:
                target_copy = await asyncio.to_thread(self.prepare_target_copy, target_root, cache_dir, analysis_dir)
            except OSError as exc:
                log.warning("php.docker.prepare_target_copy_failed", error=str(exc))
                return False, f"prepare_target_copy failed: {exc}", None
        return True, msg, target_copy

    # ---------------------------------------------------------------- tool version (cached per process)

    def tool_version(self, *cmd_and_args: str, timeout_s: int = 30) -> str | None:
        cache_key = " ".join(cmd_and_args)
        tools = spool_mod.tools_spool()
        if tools is not None:
            return tools.version(cache_key)
        if cache_key in self._version_cache:
            return self._version_cache[cache_key]
        version: str | None = None
        try:
            r = subprocess.run(
                ["docker", "run", "--rm", self.image, *cmd_and_args],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            text = (r.stdout or r.stderr or "").strip()
            version = text.splitlines()[0] if text else None
        except (OSError, subprocess.TimeoutExpired) as exc:
            log.warning("php.docker.version_failed", cmd=cmd_and_args, error=str(exc))
        self._version_cache[cache_key] = version
        return version
