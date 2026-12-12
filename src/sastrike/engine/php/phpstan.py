"""phpstan adapter (scanner): writes phpstan.neon (including larastan's extension.neon when the
target has laravel/framework vendored), runs `phpstan analyse --error-format=json`, and keeps only
security-relevant messages as LOW-confidence findings — PHPStan is a type checker, not a security
scanner, so the vast majority of its output is type-safety noise; that noise is discarded here but
counted and logged (EngineRun has no free-form counters field, so the discard count is a log line,
not part of the frozen contract).

`emit_findings` (config key, default **False**): even the keyword-filtered "security-relevant"
subset was measured at 586 findings on a 51-file real app — unusable, would
swamp the Auditor. With the default off, no Finding objects are produced at all; the raw phpstan
JSON is still written to `ctx.out_dir/phpstan.json` (for the AI stage to mine as type facts) and the
message counts are always logged (`php.phpstan.messages`) and summarized in `EngineRun.error` (not
a real error — the only free-text field on the frozen EngineRun contract) so they're visible in
the index summary without polluting findings.jsonl. Set `emit_findings: true` to opt back in."""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import ClassVar

from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    Location,
    Severity,
    compute_fingerprints,
)
from sastrike.contracts.index import Language
from sastrike.engine.base import EngineContext, EngineResult, finish_run, select_files, started_run
from sastrike.logging import get_logger
from sastrike.safe_fs import write_text_nofollow

from .docker import PhpToolbox, composer_path_repo_coverage, fallback_note
from .php_parser import DEFAULT_IMAGE, _primary_stack, _rel_to_run_dir

log = get_logger(__name__)

DEFAULT_TIMEOUT_S = 600
DEFAULT_VENDOR_PREP_TIMEOUT_S = 900
LARASTAN_EXTENSION_GLOBAL = "/root/.composer/vendor/larastan/larastan/extension.neon"
LARASTAN_EXTENSION_TARGET = "/target/vendor/larastan/larastan/extension.neon"

_SECURITY_KEYWORDS = re.compile(
    r"(sql|unserialize|\beval\b|exec\(|shell_exec|passthru|proc_open|popen|"
    r"unsafe|possibly unsafe|request(?:->|::)|password|secret|token\b|"
    r"unknown method .* on .*Request|mixed.*used|deserializ)",
    re.IGNORECASE,
)


class PhpstanAdapter:
    name = "phpstan"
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
        if bool(ctx.config.get("larastan", True)) and bool(ctx.config.get("use_target_vendor", True)):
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
        level = int(ctx.config.get("level", 5))
        timeout_s = int(ctx.config.get("timeout_s", DEFAULT_TIMEOUT_S))
        # PHPStan's parallel workers default to PHP's php.ini memory_limit (128M here), which a
        # ~3k-file / 17k-symbol project's workers blow through immediately ("Child process error:
        # PHPStan process crashed because it reached configured PHP memory limit: 128M" — hit
        # against a real target). Give it real headroom. A
        # larastan run that actually boots the app (target-vendor strategy) needs more still — 1G
        # still crashed ("reached configured PHP memory limit: 1G ... while running parallel
        # worker") against a real target, so the larastan-enabled default is higher.
        memory_limit = ctx.config.get("memory_limit")
        want_larastan = bool(ctx.config.get("larastan", True))

        note: str | None = None
        target_root_override: Path | None = None
        use_target_vendor = bool(ctx.config.get("use_target_vendor", True))

        if want_larastan and use_target_vendor and (ctx.target_root / "composer.json").is_file():
            vendor_prep_timeout_s = int(ctx.config.get("vendor_prep_timeout_s", DEFAULT_VENDOR_PREP_TIMEOUT_S))
            # prepare_analysis_target (not the two lower-level calls separately!) — it internally
            # lock-serializes both the composer steps AND the target-copy rebuild against psalm's
            # concurrent call for the SAME target (same "scanner" wave in index/builder.py).
            # Racing two unlocked `prepare_target_copy` calls corrupted the shared
            # cache_dir/target-copy directory and crashed this adapter outright ([Errno 66]
            # Directory not empty) — see docker.py's prepare_analysis_target docstring.
            ok_v, msg_v, target_copy = await toolbox.prepare_analysis_target(
                ctx.target_root, ctx.cache_dir, timeout_s=vendor_prep_timeout_s
            )
            if ok_v and target_copy is not None:
                target_root_override = target_copy
                log.info("php.phpstan.target_vendor_ready", target=str(ctx.target_root))
            else:
                log.warning("php.phpstan.target_vendor_unavailable", reason=msg_v)
                note = fallback_note("PHPStan", msg_v)

        exit_code = stdout = stderr = None
        if target_root_override is not None:
            # Booting a full app (orchestra/testbench) for real is more memory-hungry than a
            # plain analyse — 1G still crashed ("reached configured PHP memory limit: 1G ...
            # while running parallel worker") against a real target. More headroom + a single
            # worker (less peak aggregate memory) for the target-vendor/larastan case specifically.
            tv_memory_limit = memory_limit or ctx.config.get("larastan_memory_limit", "1536M")
            exit_code, stdout, stderr = await self._run_phpstan(
                toolbox, ctx, level=level, timeout_s=timeout_s, memory_limit=tv_memory_limit, with_larastan=True,
                target_root_override=target_root_override, binary="/target/vendor/bin/phpstan",
                extension_path=LARASTAN_EXTENSION_TARGET, target_writable=True, max_processes=1,
            )
            crashed, crash_reason = _phpstan_output_failed(stdout)
            if crashed:
                log.warning("php.phpstan.target_vendor_larastan_crashed", error=(crash_reason or stderr or "")[:800])
                note = f"target-vendor larastan crashed: {(crash_reason or stderr or '')[:500]}"
                target_root_override = None

        has_larastan = False
        if target_root_override is None:
            has_larastan = want_larastan and (
                (ctx.target_root / "vendor" / "laravel").exists() or (ctx.cache_dir / "vendor" / "laravel").exists()
            )
            exit_code, stdout, stderr = await self._run_phpstan(
                toolbox, ctx, level=level, timeout_s=timeout_s, memory_limit=memory_limit or "1G",
                with_larastan=has_larastan,
            )

            # Larastan fully BOOTS the target's Laravel app (via orchestra/testbench) using classes
            # from the *global* vendor tree it's installed in — verified crashing with "Class
            # ...ApplicationBuilder not found" against a real Laravel 13.17 target because the
            # bootstrapped Illuminate version didn't match. One retry without larastan recovers a
            # working (if less Laravel-aware) analysis instead of losing the whole scan.
            crashed, crash_reason = _phpstan_output_failed(stdout)
            if has_larastan and crashed:
                log.warning("php.phpstan.larastan_bootstrap_crashed_retrying_without", error=(crash_reason or stderr or "")[:500])
                prior_note = note
                note = ((prior_note + "; ") if prior_note else "") + "global larastan crashed; ran without it"
                exit_code, stdout, stderr = await self._run_phpstan(
                    toolbox, ctx, level=level, timeout_s=timeout_s, memory_limit=memory_limit or "1G",
                    with_larastan=False,
                )
                has_larastan = False

        version = toolbox.tool_version("phpstan", "--version")
        results_path = ctx.out_dir / "phpstan.json"
        # ctx.out_dir is mounted read-write into the container, which may have planted a symlink at
        # this name — never write through it.
        write_text_nofollow(results_path, stdout or "{}")

        if not stdout.strip():
            # Still nothing after every retry — a genuine crash/bootstrap failure, not "phpstan
            # found issues" (which always emits JSON).
            return EngineResult(
                run=finish_run(
                    started.model_copy(update={"version": version}),
                    exit_code=exit_code,
                    findings=0,
                    error=(stderr or note or "phpstan produced no output")[:2000],
                )
            )

        # phpstan exits 1 when it finds issues; only exit_code<0 (our own timeout/launch failure) or
        # completely unparsable output is a real adapter failure.
        try:
            doc = json.loads(stdout) if stdout.strip() else {}
        except ValueError:
            return EngineResult(
                run=finish_run(
                    started.model_copy(update={"version": version}),
                    exit_code=exit_code,
                    findings=0,
                    error=f"could not parse phpstan JSON output: {(stderr or stdout)[:1000]}",
                )
            )

        emit_findings = bool(ctx.config.get("emit_findings", False))
        findings: list[Finding] = []
        total_messages = 0
        security_relevant = 0
        for file_path, file_info in (doc.get("files") or {}).items():
            rel = _to_rel(file_path)
            for msg in file_info.get("messages") or []:
                total_messages += 1
                text = msg.get("message", "")
                if not _SECURITY_KEYWORDS.search(text):
                    continue
                security_relevant += 1
                if emit_findings:
                    findings.append(_finding_from_message(rel, msg, run_id=ctx.run_id, stack=primary_stack))

        log.info(
            "php.phpstan.messages",
            total=total_messages,
            security_relevant=security_relevant,
            discarded=total_messages - security_relevant,
            emit_findings=emit_findings,
        )

        emit_note = None
        if not emit_findings:
            emit_note = (
                f"emit_findings=false (default): {total_messages} raw phpstan messages, "
                f"{security_relevant} keyword-matched as security-relevant but not emitted as "
                f"findings — raw JSON kept at {_rel_to_run_dir(results_path, ctx.run_dir)} for "
                "later stages to use as type facts. Set phpstan.emit_findings=true to opt in."
            )
        final_note = "; ".join(n for n in (note, emit_note) if n) or None

        run = finish_run(
            started.model_copy(update={"version": version}),
            exit_code=exit_code,
            findings=len(findings),
            output_path=_rel_to_run_dir(results_path, ctx.run_dir),
            error=final_note,
        )
        return EngineResult(run=run, findings=findings)

    async def _run_phpstan(
        self,
        toolbox: PhpToolbox,
        ctx: EngineContext,
        *,
        level: int,
        timeout_s: int,
        memory_limit: str,
        with_larastan: bool,
        target_root_override: Path | None = None,
        binary: str = "phpstan",
        extension_path: str = LARASTAN_EXTENSION_GLOBAL,
        target_writable: bool = False,
        max_processes: int = 2,
    ) -> tuple[int, str, str]:
        neon_path = ctx.out_dir / "phpstan.neon"
        write_text_nofollow(
            neon_path,
            _render_neon(level=level, with_larastan=with_larastan, extension_path=extension_path, max_processes=max_processes),
        )
        args = [
            binary,
            "analyse",
            "--configuration=/out/phpstan.neon",
            "--error-format=json",
            "--no-progress",
            f"--memory-limit={memory_limit}",
        ]
        return await toolbox.run(
            args,
            target_root=target_root_override or ctx.target_root,
            out_dir=ctx.out_dir,
            target_writable=target_writable,
            cache_dir=ctx.cache_dir,
            network=False,
            timeout_s=timeout_s,
        )


def _render_neon(
    *, level: int, with_larastan: bool, extension_path: str = LARASTAN_EXTENSION_GLOBAL, max_processes: int = 2
) -> str:
    includes = f"includes:\n    - {extension_path}\n\n" if with_larastan else ""
    return f"""{includes}parameters:
    level: {level}
    paths:
        - /target
    tmpDir: /tmp/phpstan-tmp   # container-local: a bind-mounted tmpDir leaves undeletable ghost dirs on Docker Desktop (virtiofs)
    parallel:
        maximumNumberOfProcesses: {max_processes}
"""


def _phpstan_output_failed(stdout: str) -> tuple[bool, str | None]:
    """PHPStan's --error-format=json always emits SOME JSON, even on a total crash (a top-level
    "errors" array with no per-file "files" entries) — a memory-limit crash inside a parallel
    worker looks exactly like this, and is otherwise indistinguishable from "phpstan legitimately
    found nothing" (empty stdout is the ONLY other crash signal, and that alone did not catch this
    — verified against a real target-vendor larastan run: `{"totals":{"errors":1,...},"files":{},
    "errors":["Child process error: ... reached configured PHP memory limit: 1G ..."]}`, treated
    as a clean 0-finding success before this check existed). Returns (failed, reason)."""
    if not stdout.strip():
        return True, None
    try:
        doc = json.loads(stdout)
    except ValueError:
        return False, None  # let the caller's own JSON-parse error handling report this
    if not doc.get("files") and doc.get("errors"):
        return True, "; ".join(str(e) for e in doc["errors"])[:800]
    return False, None


def _to_rel(path: str) -> str:
    # PHPStan appends " (in context of class X)" to a trait's file key when it re-analyzes the
    # trait per usage site — strip that before it becomes an invalid Location.path (hit against a
    # real ~3k-file target).
    path = path.split(" (in context of", 1)[0]
    return path[len("/target/"):] if path.startswith("/target/") else path.lstrip("/")


def _finding_from_message(rel: str, msg: dict, *, run_id: str, stack) -> Finding:
    line = msg.get("line") or 1
    text = msg.get("message", "")
    location = Location(path=rel, start_line=line)
    fp, fp_loc = compute_fingerprints(  # provisional: index/builder.py applies the recipe last
        category="phpstan-security-relevant", cwe=None, path=rel, start_line=line, snippet=text
    )
    return Finding(
        id=str(uuid.uuid4()),
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.PHPSTAN,
        rule_id=msg.get("identifier") or "phpstan.security-relevant",
        category="phpstan-security-relevant",
        title=text[:200],
        description=text,
        cwe=None,
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        location=location,
        snippet=text[:4000],
        run_id=run_id,
        stack=getattr(stack, "value", stack),
    )
