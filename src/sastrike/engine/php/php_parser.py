"""php_parser adapter (indexer): runs sidecars/php-index/dump.php inside the php-tools Docker
image over every in-scope .php file (Blade handled separately by blade.py) and turns its JSONL
into Symbols/References/TaintNodes/Routes/MiddlewareInfo/CoverageEntry."""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from sastrike.contracts.index import Language, Stack
from sastrike.engine.base import (
    EngineContext,
    EngineResult,
    finish_run,
    select_files,
    started_run,
)
from sastrike.logging import get_logger
from sastrike.safe_fs import read_out_dir, write_text_nofollow

from ._dump_reader import parse_dump_jsonl
from .docker import PhpToolbox

log = get_logger(__name__)

DEFAULT_IMAGE = "sastrike/php-tools:8.3"
DEFAULT_TIMEOUT_S = 900


class PhpParserAdapter:
    name = "php-parser"
    role = "indexer"
    languages: ClassVar[set] = {Language.PHP}
    stacks: ClassVar[set | None] = None  # any PHP stack (laravel or generic)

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
        files_txt = ctx.out_dir / "files.txt"
        write_text_nofollow(files_txt, "\n".join(f.path for f in files) + "\n")

        timeout_s = int(ctx.config.get("timeout_s", DEFAULT_TIMEOUT_S))
        exit_code, stdout, stderr = await toolbox.run(
            ["php", "/opt/php-index/dump.php", "--root=/target", "--files=/out/files.txt", "--out=/out/dump.jsonl"],
            target_root=ctx.target_root,
            out_dir=ctx.out_dir,
            cache_dir=ctx.cache_dir,
            network=False,
            timeout_s=timeout_s,
        )

        dump_path = ctx.out_dir / "dump.jsonl"
        # Only a regular file the container left inside out_dir is read; a planted symlink is refused.
        if dump_path not in read_out_dir(ctx.out_dir):
            error = (stderr or stdout) if exit_code != 0 else ""
            return EngineResult(
                run=finish_run(
                    started, exit_code=exit_code, findings=0,
                    error=(error or "dump.jsonl missing or not a regular file in the output dir")[:2000],
                )
            )

        file_stack = {f.path: f.stack for f in ctx.files}
        parsed = parse_dump_jsonl(dump_path, file_stack=file_stack, primary_stack=primary_stack)

        version = toolbox.tool_version("php", "-r", "echo PHP_VERSION;")
        run = finish_run(
            started.model_copy(update={"version": version}),
            exit_code=exit_code,
            findings=0,
            output_path=_rel_to_run_dir(dump_path, ctx.run_dir),
            error=(stderr[:2000] if exit_code != 0 else None),
        )

        return EngineResult(
            run=run,
            symbols=parsed.symbols,
            references=parsed.references,
            taint_nodes=parsed.taint_nodes,
            routes=parsed.routes,
            middleware=parsed.middleware,
            coverage=parsed.coverage,
        )


def _primary_stack(ctx: EngineContext) -> Stack:
    for s in ctx.stacks:
        if s.stack == Stack.PHP_LARAVEL:
            return Stack.PHP_LARAVEL
    for s in ctx.stacks:
        if s.stack == Stack.PHP_GENERIC:
            return Stack.PHP_GENERIC
    return Stack.PHP_GENERIC


def _rel_to_run_dir(path: Path, run_dir: Path) -> str:
    try:
        return str(path.relative_to(run_dir))
    except ValueError:
        return str(path)
