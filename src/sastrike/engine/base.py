"""EngineAdapter protocol (a frozen contract). Indexers, scanners and SCA all implement this; the
builder treats them uniformly. An adapter NEVER raises out of run(): it returns an EngineResult whose
EngineRun.error explains what went wrong, so one broken tool never kills a scan."""

from __future__ import annotations

import asyncio
import os
import signal
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from sastrike.contracts.codeindex import (
    CoverageEntry,
    EngineRun,
    Flow,
    FlowEdge,
    MiddlewareInfo,
    Reference,
    Route,
    Symbol,
    TaintNode,
)
from sastrike.contracts.finding import Finding
from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, Stack, StackDetection

EngineRole = Literal["indexer", "scanner", "sca"]


class EngineContext(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    run_id: str
    target_root: Path
    run_dir: Path
    out_dir: Path = Field(description="run_dir/engines/<engine>/ — the adapter's scratch + raw output dir")
    cache_dir: Path = Field(description="runs/cache/<target_key>/ — persists across runs (vendor/, rules, node_modules)")
    aset: AnalysisSet
    files: list[AnalysisSetEntry] = Field(description="Files in scope for THIS engine")
    stacks: list[StackDetection]
    config: dict[str, Any] = Field(default_factory=dict, description="This engine's section of config/engines.yaml")
    docker: dict[str, Any] = Field(default_factory=dict, description="The `docker:` section of config/engines.yaml")


class EngineResult(BaseModel):
    run: EngineRun
    findings: list[Finding] = Field(default_factory=list)
    symbols: list[Symbol] = Field(default_factory=list)
    references: list[Reference] = Field(default_factory=list)
    routes: list[Route] = Field(default_factory=list)
    middleware: list[MiddlewareInfo] = Field(default_factory=list)
    taint_nodes: list[TaintNode] = Field(default_factory=list)
    edges: list[FlowEdge] = Field(default_factory=list)
    flows: list[Flow] = Field(default_factory=list)
    coverage: list[CoverageEntry] = Field(default_factory=list)


@runtime_checkable
class EngineAdapter(Protocol):
    name: str
    role: EngineRole
    languages: set[Language]
    stacks: set[Stack] | None  # None = any stack

    def available(self) -> tuple[bool, str]:
        """(ok, version-or-reason). Must never raise."""
        ...

    async def run(self, ctx: EngineContext) -> EngineResult: ...


def select_files(
    files: list[AnalysisSetEntry], languages: set[Language], stacks: set[Stack] | None = None
) -> list[AnalysisSetEntry]:
    out = []
    for f in files:
        if not f.included or f.language not in languages:
            continue
        if stacks is not None and f.stack not in stacks:
            continue
        out.append(f)
    return out


_FALLBACK_SECRET_FILES = [".env", ".env.*", "**/*.pem", "**/*.key", "**/id_rsa*"]


def secret_file_patterns(ctx: EngineContext) -> list[str]:
    """`analysis_set.secret_files` (.env, *.pem, …) — scanners exclude them: their findings would carry
    secret text, and the redaction pre-pass already reports the secrets in them. The builder passes the
    run's list as `ctx.config["secret_files"]`; an adapter run standalone falls back to sastrike.yaml."""
    configured = ctx.config.get("secret_files")
    if configured:
        return list(configured)
    try:
        from sastrike.config import load_config

        cfg, _, _ = load_config()
        return list(cfg.analysis_set.secret_files)
    except Exception:  # noqa: BLE001 - never let a config hiccup break scanning
        return list(_FALLBACK_SECRET_FILES)


def started_run(name: str, stack: Stack | None, files: int, *, version: str | None = None, sandbox: str = "host") -> EngineRun:
    return EngineRun(
        engine=name,
        version=version,
        stack=stack,
        started_at=datetime.now(UTC),
        finished_at=None,
        exit_code=None,
        files_in_scope=files,
        findings=0,
        sandbox=sandbox,
    )


def finish_run(run: EngineRun, *, exit_code: int | None, findings: int, output_path: str | None = None, error: str | None = None) -> EngineRun:
    return run.model_copy(
        update={
            "finished_at": datetime.now(UTC),
            "exit_code": exit_code,
            "findings": findings,
            "output_path": output_path,
            "error": error,
        }
    )


def failed_run(name: str, stack: Stack | None, files: int, error: str, *, sandbox: str = "host") -> EngineRun:
    run = started_run(name, stack, files, sandbox=sandbox)
    return finish_run(run, exit_code=None, findings=0, error=error)


# ------------------------------------------------------------------------------ subprocess timeouts
async def spawn_in_session(*cmd: str, **kwargs: Any) -> asyncio.subprocess.Process:
    """Start ``cmd`` as the leader of a NEW process group (``start_new_session=True``) with piped
    stdout/stderr by default, so a timeout can kill the tool AND everything it spawned."""
    kwargs.setdefault("stdout", asyncio.subprocess.PIPE)
    kwargs.setdefault("stderr", asyncio.subprocess.PIPE)
    return await asyncio.create_subprocess_exec(*cmd, start_new_session=True, **kwargs)


def kill_process_group(proc: asyncio.subprocess.Process) -> None:
    """SIGKILL the process group led by ``proc`` (spawned via spawn_in_session). Already gone is fine."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:  # the group id was recycled by someone else's process: kill only ours
        try:
            proc.kill()
        except ProcessLookupError:
            pass


async def communicate_or_kill(
    proc: asyncio.subprocess.Process, timeout: float, *, input: bytes | None = None,
) -> tuple[bytes, bytes]:
    """``proc.communicate(input)`` bounded by ``timeout``. On timeout — and on cancellation (Ctrl+C / task
    cancel), which a new session no longer delivers to the tool as SIGINT — the whole process group is
    killed and reaped before the exception is re-raised: a tool never keeps running in the background."""
    try:
        return await asyncio.wait_for(proc.communicate(input), timeout=timeout)
    except BaseException:
        kill_process_group(proc)
        try:
            await asyncio.shield(proc.wait())
        except asyncio.CancelledError:
            pass  # cancelled again while reaping: the group is already SIGKILLed
        raise
