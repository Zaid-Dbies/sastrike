"""progpilot adapter (scanner): runs the progpilot phar (a generic PHP taint analyzer — it has
NO Laravel-specific signatures, so it mostly catches raw superglobal / native-function taint, not
Eloquent/Request-facade patterns; documented as a real limitation, not a bug) and turns its JSON
array of vulnerabilities into findings + complete=True flows."""

from __future__ import annotations

import json
import uuid
from typing import ClassVar

from sastrike.contracts.codeindex import Flow, TaintNode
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
from sastrike.index import ids
from sastrike.logging import get_logger
from sastrike.safe_fs import write_text_nofollow

from .docker import PhpToolbox
from .php_parser import DEFAULT_IMAGE, _primary_stack, _rel_to_run_dir

log = get_logger(__name__)

DEFAULT_TIMEOUT_S = 900


class ProgpilotAdapter:
    name = "progpilot"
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
        config_path = ctx.out_dir / "progpilot.json"
        # progpilot's config schema for custom Laravel sources/sinks is undocumented/unreliable
        # (see docker/php-tools/README.md); `{}` keeps its built-in signature set (superglobals,
        # native PHP sinks) — verified against a hand-written vulnerable fixture during development.
        write_text_nofollow(config_path, "{}\n")

        timeout_s = int(ctx.config.get("timeout_s", DEFAULT_TIMEOUT_S))
        exit_code, stdout, stderr = await toolbox.run(
            ["progpilot", "--configuration=/out/progpilot.json", "/target"],
            target_root=ctx.target_root,
            out_dir=ctx.out_dir,
            cache_dir=ctx.cache_dir,
            network=False,
            timeout_s=timeout_s,
        )

        version = toolbox.tool_version("progpilot", "--version")
        raw_path = ctx.out_dir / "progpilot.raw.json"
        # out_dir is container-writable: never write through a planted symlink.
        write_text_nofollow(raw_path, stdout or "[]")

        if exit_code not in (0, 1) or not stdout.strip():
            return EngineResult(
                run=finish_run(
                    started.model_copy(update={"version": version}),
                    exit_code=exit_code,
                    findings=0,
                    error=(stderr or "progpilot produced no output")[:2000] if exit_code not in (0, 1) else None,
                )
            )

        try:
            vulns = json.loads(stdout)
        except ValueError:
            return EngineResult(
                run=finish_run(
                    started.model_copy(update={"version": version}),
                    exit_code=exit_code,
                    findings=0,
                    error=f"could not parse progpilot JSON: {stdout[:1000]}",
                )
            )

        findings: list[Finding] = []
        taint_nodes: list[TaintNode] = []
        flows: list[Flow] = []

        for v in vulns or []:
            f, source_node, sink_node, flow = _finding_from_vuln(v, run_id=ctx.run_id, stack=primary_stack)
            if f is None:
                continue
            findings.append(f)
            taint_nodes.extend([source_node, sink_node])
            flows.append(flow)

        run = finish_run(
            started.model_copy(update={"version": version}),
            exit_code=exit_code,
            findings=len(findings),
            output_path=_rel_to_run_dir(raw_path, ctx.run_dir),
            error=None,
        )
        return EngineResult(run=run, findings=findings, taint_nodes=taint_nodes, flows=flows)


def _to_rel(path: str) -> str:
    return path[len("/target/"):] if path.startswith("/target/") else path.lstrip("/")


def _finding_from_vuln(v: dict, *, run_id: str, stack):
    try:
        src_file = _to_rel((v.get("source_file") or ["?"])[0])
        src_line = (v.get("source_line") or [1])[0]
        src_name = (v.get("source_name") or ["?"])[0]
        sink_file = _to_rel(v.get("sink_file") or "?")
        sink_line = v.get("sink_line") or 1
        sink_name = v.get("sink_name") or "?"
        vuln_name = v.get("vuln_name") or "vulnerability"
        cwe_raw = v.get("vuln_cwe")
        cwe = cwe_raw.replace("CWE_", "CWE-") if cwe_raw else None
    except (KeyError, IndexError, TypeError):
        return None, None, None, None

    stack_val = getattr(stack, "value", stack)
    source_node = TaintNode(
        id=ids.node_id(src_file, src_line, None, "source", vuln_name),
        role="source",
        sub_kind="request_input",
        location=Location(path=src_file, start_line=src_line),
        symbol_id=None,
        snippet=str(src_name)[:1000],
        pattern_id=f"progpilot.{vuln_name}",
        engine=Engine.PROGPILOT,
        confidence=Confidence.HIGH,
        attrs={"vuln_id": v.get("vuln_id")},
    )
    sink_node = TaintNode(
        id=ids.node_id(sink_file, sink_line, None, "sink", vuln_name),
        role="sink",
        sub_kind=vuln_name,
        location=Location(path=sink_file, start_line=sink_line),
        symbol_id=None,
        snippet=str(sink_name)[:1000],
        pattern_id=f"progpilot.{vuln_name}",
        engine=Engine.PROGPILOT,
        confidence=Confidence.HIGH,
        attrs={"vuln_id": v.get("vuln_id"), "cwe": cwe},
    )
    flow = Flow(
        id=ids.flow_id(source_node.id, sink_node.id, Engine.PROGPILOT.value),
        source_id=source_node.id,
        sink_id=sink_node.id,
        edge_ids=[],
        engine=Engine.PROGPILOT,
        complete=True,
        confidence=Confidence.HIGH,
        notes=f"progpilot taint-style: {src_name} -> {sink_name}",
    )

    snippet = f"{sink_name}(... {src_name} ...)"
    fp, fp_loc = compute_fingerprints(  # provisional: index/builder.py applies the recipe last
        category=vuln_name, cwe=cwe, path=sink_file, start_line=sink_line, snippet=snippet
    )
    finding = Finding(
        id=str(uuid.uuid4()),
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.PROGPILOT,
        rule_id=f"progpilot.{vuln_name}",
        category=vuln_name,
        title=f"{vuln_name.replace('_', ' ')}: {src_name} reaches {sink_name}()",
        description=(
            f"progpilot taint analysis: tainted value {src_name} (from {src_file}:{src_line}) "
            f"reaches sink {sink_name}() at {sink_file}:{sink_line}."
        ),
        cwe=cwe,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path=sink_file, start_line=sink_line),
        snippet=snippet,
        run_id=run_id,
        stack=stack_val,
    )
    return finding, source_node, sink_node, flow
