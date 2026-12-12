"""psalm adapter (scanner): writes a psalm.xml listing every in-scope PHP file, runs Psalm with
--taint-analysis --output-format=sarif inside the php-tools image, and parses the SARIF report.

Laravel plugin strategy (see docker/php-tools/README.md "target-vendor strategy" for the full
writeup): psalm/plugin-laravel fully BOOTS the target's Laravel app to introspect real container
bindings, so it must run against a psalm/plugin-laravel + vimeo/psalm build resolved against the
TARGET's OWN composer.json/lock (`PhpToolbox.prepare_analysis_vendor` + `prepare_target_copy`) —
using the globally `composer global require`d plugin (a fixed version, pinned at image-build time)
crashes whenever it doesn't match the target's actual Illuminate version. When target-vendor prep
is unavailable (no composer.json, composer install/require fails — e.g. a private git dependency)
or the target-tailored plugin STILL crashes, this falls back to the global vendor's psalm, with
the Laravel plugin enabled only if `vendor/laravel` is visible, and one retry without the plugin
if that also crashes — never losing the whole scan to an upstream plugin/version mismatch.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import ClassVar
from xml.sax.saxutils import quoteattr

from sastrike.contracts.finding import Engine
from sastrike.contracts.index import Language
from sastrike.engine.base import EngineContext, EngineResult, finish_run, select_files, started_run
from sastrike.logging import get_logger
from sastrike.safe_fs import read_out_dir, write_text_nofollow

from .docker import PhpToolbox, composer_path_repo_coverage, fallback_note
from .php_parser import DEFAULT_IMAGE, _primary_stack, _rel_to_run_dir

log = get_logger(__name__)

# Psalm's own taint analysis over ~3k files can run long. Default measured against a large
# real-world Laravel codebase.
DEFAULT_TIMEOUT_S = 1800
DEFAULT_VENDOR_PREP_TIMEOUT_S = 900


class PsalmAdapter:
    name = "psalm"
    role = "scanner"
    languages: ClassVar[set] = {Language.PHP}
    stacks: ClassVar[set | None] = None

    def __init__(self, image: str = DEFAULT_IMAGE, docker_cfg: dict | None = None) -> None:
        self.image = image
        self.docker_cfg = docker_cfg or {}

    def _toolbox(self, ctx: EngineContext) -> PhpToolbox:
        docker_cfg = {**self.docker_cfg, **(ctx.docker or {})}
        image = (ctx.docker or {}).get("php_image", self.image)
        return PhpToolbox(image, docker_cfg)

    def available(self) -> tuple[bool, str]:
        return PhpToolbox(self.image, self.docker_cfg).available()

    async def run(self, ctx: EngineContext) -> EngineResult:
        result = await self._run(ctx)
        if bool(ctx.config.get("use_target_vendor", True)):
            # composer `path` repositories outside the target are dropped from the staged composer
            # project (engine/php/docker.py); say so in coverage, cached vendor or not.
            result.coverage.extend(composer_path_repo_coverage(ctx.target_root, _primary_stack(ctx)))
        return result

    async def _run(self, ctx: EngineContext) -> EngineResult:
        files = select_files(ctx.files, self.languages, None)
        primary_stack = _primary_stack(ctx)
        started = started_run(self.name, primary_stack, len(files), sandbox=f"docker:{self.image}")

        if not files:
            return EngineResult(run=finish_run(started, exit_code=0, findings=0))

        toolbox = self._toolbox(ctx)
        ok, msg = toolbox.available()
        if not ok:
            return EngineResult(run=finish_run(started, exit_code=None, findings=0, error=msg))

        ctx.out_dir.mkdir(parents=True, exist_ok=True)
        level = int(ctx.config.get("level", 4))
        timeout_s = int(ctx.config.get("timeout_s", DEFAULT_TIMEOUT_S))
        version = toolbox.tool_version("psalm", "--version")

        note: str | None = None
        target_root_override: Path | None = None
        use_target_vendor = bool(ctx.config.get("use_target_vendor", True))

        if use_target_vendor and (ctx.target_root / "composer.json").is_file():
            vendor_prep_timeout_s = int(ctx.config.get("vendor_prep_timeout_s", DEFAULT_VENDOR_PREP_TIMEOUT_S))
            ok_v, msg_v, target_copy = await toolbox.prepare_analysis_target(
                ctx.target_root, ctx.cache_dir, timeout_s=vendor_prep_timeout_s
            )
            if ok_v and target_copy is not None:
                target_root_override = target_copy
                log.info("php.psalm.target_vendor_ready", target=str(ctx.target_root))
            else:
                log.warning("php.psalm.target_vendor_unavailable", reason=msg_v)
                note = fallback_note("Psalm", msg_v)

        exit_code = stdout = stderr = None
        sarif_path: Path
        if target_root_override is not None:
            exit_code, stdout, stderr, sarif_path, _ = await self._run_psalm(
                toolbox, ctx, files, level=level, timeout_s=timeout_s, with_laravel_plugin=True,
                target_root_override=target_root_override, binary="/target/vendor/bin/psalm",
                target_writable=True,
            )
            if not _report_ready(sarif_path):
                # Even a target-tailored plugin build crashed — capture the exact exception and
                # fall back to the legacy global-vendor path rather than losing the whole scan.
                log.warning("php.psalm.target_vendor_plugin_crashed", error=(stderr or stdout or "")[:800])
                note = f"target-vendor psalm/plugin-laravel crashed: {(stderr or stdout or '')[:500]}"
                target_root_override = None

        if target_root_override is None:
            has_laravel_vendor = (ctx.target_root / "vendor" / "laravel").exists() or (
                ctx.cache_dir / "vendor" / "laravel"
            ).exists()
            exit_code, stdout, stderr, sarif_path, _plugin_used = await self._run_psalm(
                toolbox, ctx, files, level=level, timeout_s=timeout_s, with_laravel_plugin=has_laravel_vendor
            )

            # psalm/plugin-laravel fully BOOTS the target's Laravel app. Installed in the *global*
            # vendor tree, that boot can use an Illuminate version incompatible with the target's —
            # verified crashing with "Class ...AliasLoader not found" against a real Laravel 13.17
            # target. One retry WITHOUT the plugin recovers a working (if less framework-aware)
            # taint run rather than losing the whole scan to an upstream plugin/version clash.
            if has_laravel_vendor and not _report_ready(sarif_path):
                log.warning("php.psalm.laravel_plugin_crashed_retrying_without", error=(stderr or stdout or "")[:500])
                prior_note = note
                note = ((prior_note + "; ") if prior_note else "") + "global psalm/plugin-laravel crashed; ran without it"
                exit_code, stdout, stderr, sarif_path, _plugin_used = await self._run_psalm(
                    toolbox, ctx, files, level=level, timeout_s=timeout_s, with_laravel_plugin=False
                )

        # Psalm crashes outright (TypeParseTreeException) on a single malformed docblock anywhere in the
        # project — measured on a real Laravel app ("Invalid type 'App\\…\\GradeBook\\*'"). Find the file(s) that
        # contain the offending literal, drop them from the file list, retry; up to 3 rounds. The dropped
        # files are reported in the run note so coverage stays honest.
        dropped: list[str] = []
        for _round in range(3):
            if _report_ready(sarif_path):
                break
            literal = _crash_literal(stderr or stdout or "")
            if not literal:
                break
            culprits = _files_mentioning(files, literal, ctx.target_root)
            if not culprits:
                break
            files = [f for f in files if f.path not in culprits]
            dropped.extend(culprits)
            log.warning("php.psalm.dropping_unparsable_files", files=culprits, literal=literal[:120])
            exit_code, stdout, stderr, sarif_path, _plugin_used = await self._run_psalm(
                toolbox, ctx, files, level=level, timeout_s=timeout_s, with_laravel_plugin=False
            )
        if dropped:
            note = ((note + "; ") if note else "") + f"skipped {len(dropped)} file(s) psalm cannot parse: {', '.join(dropped[:5])}"

        # Psalm exits non-zero when it finds issues — that's expected, not a run failure.
        if not _report_ready(sarif_path):
            return EngineResult(
                run=finish_run(
                    started.model_copy(update={"version": version}),
                    exit_code=exit_code,
                    findings=0,
                    error=(stderr or stdout or note or "psalm produced no SARIF output")[:2000],
                )
            )

        _normalize_sarif_uris(sarif_path)

        try:
            from sastrike.engine.sarif import parse_sarif
        except ImportError:
            from ._sarif_min import parse_sarif

        findings, flows, taint_nodes, edges = parse_sarif(
            sarif_path, engine=Engine.PSALM, target_root=ctx.target_root, run_id=ctx.run_id, stack=primary_stack
        )
        # Psalm taint results are a complete, engine-confirmed source->sink path.
        flows = [f.model_copy(update={"complete": True}) for f in flows]

        run = finish_run(
            started.model_copy(update={"version": version}),
            exit_code=exit_code,
            findings=len(findings),
            output_path=_rel_to_run_dir(sarif_path, ctx.run_dir),
            error=note,
        )
        return EngineResult(run=run, findings=findings, flows=flows, taint_nodes=taint_nodes, edges=edges)

    async def _run_psalm(
        self,
        toolbox: PhpToolbox,
        ctx: EngineContext,
        files,
        *,
        level: int,
        timeout_s: int,
        with_laravel_plugin: bool,
        target_root_override: Path | None = None,
        binary: str = "psalm",
        target_writable: bool = False,
    ) -> tuple[int, str, str, Path, bool]:
        psalm_xml = ctx.out_dir / "psalm.xml"
        write_text_nofollow(psalm_xml, _render_psalm_xml(files, level=level, with_laravel_plugin=with_laravel_plugin))
        sarif_path = ctx.out_dir / "psalm.sarif"
        if sarif_path.exists() or sarif_path.is_symlink():
            sarif_path.unlink()

        args = [binary, "--config=/out/psalm.xml"]
        if target_root_override is not None:
            # Without an explicit --root, Psalm looks for composer.json/vendor/autoload.php
            # relative to its own cwd (the image's WORKDIR, /opt/php-index) — not /target — and
            # fails outright ("Could not find any composer autoloaders … Add a --root= flag").
            # Only safe to pin here: /target IS the target-copy, which genuinely has its own
            # composer.json + vendor/. Pinning it unconditionally (including the legacy
            # global-vendor path, where /target may have no composer.json at all) was tried first
            # and made Psalm ALSO visit the global vendor tree's composer "autoload.files" and
            # crash on an unrelated malformed docblock — verified against a real image build.
            args.append("--root=/target")
        args += [
            "--taint-analysis",
            "--output-format=sarif",
            "--report=/out/psalm.sarif",
            "--no-cache",
            "--threads=4",
            "--no-progress",
        ]
        exit_code, stdout, stderr = await toolbox.run(
            args,
            target_root=target_root_override or ctx.target_root,
            out_dir=ctx.out_dir,
            target_writable=target_writable,
            cache_dir=ctx.cache_dir,
            network=False,
            timeout_s=timeout_s,
        )
        return exit_code, stdout, stderr, sarif_path, with_laravel_plugin


def _report_ready(sarif_path: Path) -> bool:
    """The SARIF report exists as a regular file inside the (container-writable) out dir. A symlink
    or special file planted there by the container is refused."""
    return sarif_path in read_out_dir(sarif_path.parent)


_RELATIVE_TARGET_URI_RE = re.compile(r"^(?:\.\./)+target/")


def _normalize_sarif_uris(sarif_path: Path) -> None:
    """Psalm sometimes reports SARIF artifactLocation.uri values relative to somewhere other than
    the psalm.xml config directory — e.g. "../target/app/Foo.php" instead of the usual
    "/target/app/Foo.php" — observed specifically when psalm/plugin-laravel is active and shifts
    Psalm's notion of the project root to the booted Laravel app's base_path(). A CLI `--root
    /target` flag was tried to force consistent absolute reporting, but it changes Psalm's config
    resolution enough to make it ALSO visit the *global* vendor tree's composer "autoload.files"
    entries — which crashed with an unrelated "Unrecognized template '$key'" error inside a
    third-party docblock, verified against a real image build. Normalizing the URI string in the
    SARIF output afterward is more surgical: `sastrike.engine.sarif._clean_uri` only strips a
    literal "/target/" prefix, so an uncorrected "../target/..." URI resolves to an invalid,
    non-target-relative Location.path and crashes index/builder.py. Best-effort and in place —
    never raises; a malformed/unreadable SARIF is left untouched for parse_sarif's own handling."""
    try:
        doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return

    # Every artifactLocation in the file, wherever it sits: the result's own location, the steps of a
    # taint flow (codeFlows), related locations. Correcting only the first kind left a "../target/…"
    # path in a flow step, which failed validation and discarded the whole Psalm result.
    changed = False
    stack: list = [doc]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            art = node.get("artifactLocation")
            if isinstance(art, dict) and isinstance(art.get("uri"), str):
                m = _RELATIVE_TARGET_URI_RE.match(art["uri"])
                if m:
                    art["uri"] = "file:///target/" + art["uri"][m.end() :]
                    changed = True
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)

    if changed:
        try:
            write_text_nofollow(sarif_path, json.dumps(doc))
        except OSError as exc:
            log.warning("php.psalm.sarif_normalize_write_failed", error=str(exc))


_CRASH_LITERAL_RE = re.compile(r"(?:Invalid type|Unrecognized template|Unexpected token|Unrecognized type) '([^']{1,300})'")


def _crash_literal(text: str) -> str | None:
    """The docblock fragment Psalm choked on, from a TypeParseTreeException message; None if absent."""
    m = _CRASH_LITERAL_RE.search(text)
    if not m:
        return None
    # Psalm prints the fully-qualified form; the source usually has the last segments only.
    lit = m.group(1).strip()
    return lit


def _files_mentioning(files, literal: str, root: Path) -> list[str]:
    """Paths (from `files`) whose text contains `literal` or its trailing segment (e.g. 'GradeBook\\*')."""
    needles = {literal}
    tail = literal.rsplit("\\", 2)
    if len(tail) >= 2:
        needles.add("\\".join(tail[-2:]))
    out = []
    for f in files:
        try:
            text = (root / f.path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if any(n in text for n in needles):
            out.append(f.path)
    return out


def _render_psalm_xml(files, *, level: int, with_laravel_plugin: bool) -> str:
    file_entries = "\n".join(f'        <file name={quoteattr("/target/" + f.path)}/>' for f in files)
    plugins = (
        '\n    <plugins>\n        <pluginClass class="Psalm\\LaravelPlugin\\Plugin"/>\n    </plugins>'
        if with_laravel_plugin
        else ""
    )
    return f"""<?xml version="1.0"?>
<psalm
    errorLevel="{level}"
    resolveFromConfigFile="true"
    findUnusedBaselineEntry="false"
    findUnusedCode="false"
>
    <projectFiles>
{file_entries}
    </projectFiles>{plugins}
</psalm>
"""
