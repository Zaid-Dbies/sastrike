"""blade adapter (indexer): runs sidecars/php-index/blade.php inside the php-tools Docker image
over every .blade.php in scope. Emits Symbol(kind=VIEW) + TaintNode(raw_html/escaped_html/…).

`parse_blade_jsonl` is factored out from `run()` so the JSONL -> contract-object mapping can be
unit-tested against a recorded fixture without Docker (see tests/test_php_blade.py)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar

from sastrike.contracts.codeindex import CoverageEntry, CoverageStatus, Symbol, SymbolKind, TaintNode
from sastrike.contracts.finding import Confidence, Location
from sastrike.contracts.index import Language, Stack
from sastrike.engine.base import EngineContext, EngineResult, finish_run, select_files, started_run
from sastrike.index import ids
from sastrike.logging import get_logger
from sastrike.safe_fs import read_out_dir, write_text_nofollow

from .docker import PhpToolbox
from .php_parser import DEFAULT_IMAGE, _primary_stack, _rel_to_run_dir

log = get_logger(__name__)

DEFAULT_TIMEOUT_S = 600


@dataclass
class BladeParse:
    symbols: list[Symbol] = field(default_factory=list)
    taint_nodes: list[TaintNode] = field(default_factory=list)
    coverage: list[CoverageEntry] = field(default_factory=list)
    errors: int = 0


def parse_blade_jsonl(path: Path, *, file_stack: dict[str, Stack | None], primary_stack: Stack) -> BladeParse:
    out = BladeParse()
    if not path.is_file():
        return out

    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            file_path = rec.get("file")
            stack = file_stack.get(file_path, primary_stack) or primary_stack

            if rec.get("t") == "symbol":
                qn = rec["qualified_name"]
                start_line = rec.get("start_line") or 1
                sid = ids.symbol_id(stack, file_path, SymbolKind.VIEW.value, qn, start_line)
                out.symbols.append(
                    Symbol(
                        id=sid,
                        stack=stack,
                        language=Language.BLADE,
                        kind=SymbolKind.VIEW,
                        name=rec.get("name") or qn,
                        qualified_name=qn,
                        location=Location(path=file_path, start_line=start_line, end_line=rec.get("end_line")),
                        parent_id=None,
                        signature=None,
                        modifiers=[],
                        attrs=rec.get("attrs") or {},
                        parser="blade",
                    )
                )
            elif rec.get("t") == "taint":
                line_no = rec.get("line") or 1
                col = rec.get("col")
                symbol_qn = rec.get("symbol_qn")
                symbol_id = (
                    ids.symbol_id(stack, file_path, SymbolKind.VIEW.value, symbol_qn, 1) if symbol_qn else None
                )
                out.taint_nodes.append(
                    TaintNode(
                        id=ids.node_id(file_path, line_no, col, rec.get("role", "sink"), rec.get("sub_kind", "")),
                        role=rec.get("role", "sink"),
                        sub_kind=rec.get("sub_kind", ""),
                        location=Location(path=file_path, start_line=line_no, start_col=col),
                        symbol_id=symbol_id,
                        snippet=(rec.get("snippet") or "")[:1000],
                        pattern_id=rec.get("pattern_id", ""),
                        engine="blade",
                        confidence=Confidence(rec.get("confidence", "low")),
                        attrs=rec.get("attrs") or {},
                    )
                )
            elif rec.get("t") == "error":
                out.errors += 1
                out.coverage.append(
                    CoverageEntry(
                        path=file_path or "?",
                        language=Language.BLADE,
                        stack=stack,
                        status=CoverageStatus.PARSE_FAILED,
                        parser="blade",
                        reason=rec.get("message"),
                    )
                )
    return out


class BladeAdapter:
    name = "blade"
    role = "indexer"
    languages: ClassVar[set] = {Language.BLADE}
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
            ["php", "/opt/php-index/blade.php", "--root=/target", "--out=/out", "--files=/out/files.txt"],
            target_root=ctx.target_root,
            out_dir=ctx.out_dir,
            cache_dir=ctx.cache_dir,
            network=False,
            timeout_s=timeout_s,
        )

        blade_jsonl = ctx.out_dir / "blade.jsonl"
        # Only a regular file the container left inside out_dir is read; a planted symlink is refused.
        if blade_jsonl not in read_out_dir(ctx.out_dir):
            error = (stderr or stdout) if exit_code != 0 else ""
            return EngineResult(
                run=finish_run(
                    started, exit_code=exit_code, findings=0,
                    error=(error or "blade.jsonl missing or not a regular file in the output dir")[:2000],
                )
            )

        file_stack = {f.path: f.stack for f in ctx.files}
        parsed = parse_blade_jsonl(blade_jsonl, file_stack=file_stack, primary_stack=primary_stack)

        version = toolbox.tool_version("php", "-r", "echo PHP_VERSION;")
        run = finish_run(
            started.model_copy(update={"version": version}),
            exit_code=exit_code,
            findings=0,
            output_path=_rel_to_run_dir(blade_jsonl, ctx.run_dir),
            error=(stderr[:2000] if exit_code != 0 else None),
        )
        return EngineResult(run=run, symbols=parsed.symbols, taint_nodes=parsed.taint_nodes, coverage=parsed.coverage)
