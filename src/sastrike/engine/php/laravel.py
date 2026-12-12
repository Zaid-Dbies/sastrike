"""laravel adapter (indexer): Python-side Laravel semantics layered on top of what php_parser
already produced. It reads php_parser's OWN dump.jsonl again (ctx.out_dir sibling
`../php_parser/dump.jsonl`) rather than querying the index DB, so it can run as an independent
engine step. It finalizes Route.handler_symbol_id / route_model_bindings / auth_required, emits
VALIDATION FlowEdges from a handler to its FormRequest, and flags two deterministic risk patterns:
wide-open mass assignment and unauthenticated mutating admin/api routes.

NOTE on the engine label: these two risk patterns would naturally be
`Finding(engine='laravel', ...)`, but `contracts.finding.Finding.engine` is a STRICT `Engine` enum
(frozen contract) with no member for Sastrike's own index-heuristic layer — unlike
`TaintNode.engine`/`Flow.engine`/`FlowEdge.engine`, which are deliberately `Engine | str` for
exactly this situation (see `EdgeKind`/`Flow` usage and index/flows.py's own 'index-heuristic'
convention). Constructing `Finding(engine="laravel")` would raise a ValidationError.
Rather than silently dropping the two findings, they are emitted with
`engine=Engine.OPENGREP` (closest taxonomic fit: deterministic AST/pattern-rule findings, not an
AI verdict, not a taint-flow tool) and a `sastrike.laravel.*` rule_id + `extra.producer` marker so
they are never confused with actual Opengrep output in per-engine benchmarking. A future
contracts revision should add e.g. `Engine.INDEX_HEURISTIC`.
"""

from __future__ import annotations

import re
import uuid
from typing import ClassVar

from sastrike.contracts.codeindex import EdgeKind, FlowEdge, ReferenceKind
from sastrike.contracts.finding import Confidence, Engine, Finding, Severity, compute_fingerprints
from sastrike.contracts.index import Language, Stack
from sastrike.engine.base import EngineContext, EngineResult, finish_run, started_run
from sastrike.index import ids
from sastrike.logging import get_logger
from sastrike.safe_fs import read_out_dir

from ._dump_reader import parse_dump_jsonl
from .php_parser import _primary_stack

log = get_logger(__name__)

_AUTH_MIDDLEWARE_RE = re.compile(r"^(auth|sanctum|verified|signed)(:.*)?$|^can:")
_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_GUARDED_PATH_PREFIXES = ("/admin", "/api")


class LaravelAdapter:
    name = "laravel"
    role = "indexer"
    languages: ClassVar[set] = {Language.PHP}
    stacks: ClassVar[set] = {Stack.PHP_LARAVEL}
    # Duck-typed dependency hint for index/builder.py's topological wave scheduling: this adapter
    # reads php_parser's dump.jsonl straight off disk (see the module docstring above), so it must
    # not start until php_parser's run() has returned. See builder._topo_waves.
    depends_on: ClassVar[set[str]] = {"php-parser"}

    def available(self) -> tuple[bool, str]:
        return True, "pure-python semantics over php_parser output; no external tool"

    async def run(self, ctx: EngineContext) -> EngineResult:
        primary_stack = _primary_stack(ctx)
        started = started_run(self.name, primary_stack, 0, sandbox="host")

        if not any(s.stack == Stack.PHP_LARAVEL for s in ctx.stacks):
            return EngineResult(run=finish_run(started, exit_code=0, findings=0))

        # PhpParserAdapter.name is "php-parser" (hyphen) — must match exactly, since builder.py
        # derives each adapter's out_dir from `run_dir / "engines" / adapter.name` and this reads
        # that SAME sibling path directly off disk (see the module docstring). A hardcoded
        # "php_parser" (underscore) never matches.
        dump_path = ctx.out_dir.parent / "php-parser" / "dump.jsonl"
        # That dir is mounted read-write into php-parser's container: only a regular file the
        # container left there is read, never a planted symlink.
        if dump_path not in read_out_dir(dump_path.parent):
            return EngineResult(
                run=finish_run(
                    started,
                    exit_code=None,
                    findings=0,
                    error=(
                        "Skipped: the PHP code reader (php-parser) did not produce its output, so routes and "
                        "controllers could not be mapped. This usually means Docker is not running or the PHP "
                        "tools are not installed (see Setup)."
                    ),
                )
            )

        file_stack = {f.path: f.stack for f in ctx.files}
        parsed = parse_dump_jsonl(dump_path, file_stack=file_stack, primary_stack=Stack.PHP_LARAVEL)

        by_qn: dict[str, str] = {}
        by_qn_meta: dict[str, dict] = {}
        for (_file, qn), meta in parsed.symbol_meta.items():
            by_qn[qn] = meta["symbol"].id
            by_qn_meta[qn] = meta

        use_map = _build_use_map(parsed.references)
        model_short = {
            qn.rsplit("\\", 1)[-1]: qn for (_f, qn), meta in parsed.symbol_meta.items() if meta["kind"] == "model"
        }

        routes = []
        edges: list[FlowEdge] = []
        findings: list[Finding] = []

        for route in parsed.routes:
            resolved_class, method = _resolve_handler(route.handler_raw, route.location.path, use_map)
            handler_symbol_id = None
            handler_meta = None
            if resolved_class and method:
                qn = f"{resolved_class}::{method}"
                handler_symbol_id = by_qn.get(qn)
                handler_meta = by_qn_meta.get(qn)

            route_model_bindings: dict[str, str] = {}
            if handler_meta:
                # Type hints are written in the file that DECLARES the handler method (the
                # controller), not the routes/*.php file that references it — resolve `use`
                # imports against the handler's own file.
                handler_file = handler_meta["symbol"].location.path
                params = handler_meta["attrs"].get("params") or []
                for p in params:
                    ptype_short = (p.get("type") or "").lstrip("?").rsplit("\\", 1)[-1]
                    pname = p.get("name")
                    if ptype_short in model_short and (pname in route.params or len(route.params) == 1):
                        route_model_bindings[pname] = model_short[ptype_short]

                    ptype_qn = _resolve_type(p.get("type"), handler_file, use_map)
                    meta = by_qn_meta.get(ptype_qn) if ptype_qn else None
                    if meta and meta["kind"] == "form_request" and handler_symbol_id:
                        fr_symbol_id = meta["symbol"].id
                        edges.append(
                            FlowEdge(
                                id=ids.edge_id(
                                    EdgeKind.VALIDATION.value,
                                    handler_symbol_id,
                                    fr_symbol_id,
                                    route.location.path,
                                    route.location.start_line,
                                ),
                                kind=EdgeKind.VALIDATION,
                                from_id=handler_symbol_id,
                                to_id=fr_symbol_id,
                                location=route.location,
                                engine="laravel",
                                confidence=Confidence.HIGH,
                            )
                        )

            auth_required = any(_AUTH_MIDDLEWARE_RE.match(m) for m in route.middleware)

            routes.append(
                route.model_copy(
                    update={
                        "handler_symbol_id": handler_symbol_id,
                        "route_model_bindings": route_model_bindings,
                        "auth_required": auth_required,
                    }
                )
            )

            if (
                not auth_required
                and any(route.path.startswith(p) for p in _GUARDED_PATH_PREFIXES)
                and any(m in _MUTATING_METHODS for m in route.methods)
            ):
                findings.append(_unauth_route_finding(route, ctx.run_id))

        for meta in parsed.symbol_meta.values():
            if meta["kind"] != "model":
                continue
            attrs = meta["attrs"]
            fillable = attrs.get("fillable") or []
            guarded = attrs.get("guarded") or []
            unsafe = (guarded == [] and not fillable) or fillable == ["*"]
            if unsafe:
                findings.append(_mass_assignment_finding(meta["symbol"], ctx.run_id))

        run = finish_run(started, exit_code=0, findings=len(findings))
        return EngineResult(run=run, routes=routes, edges=edges, findings=findings)


def _build_use_map(references) -> dict[str, dict[str, str]]:
    use_map: dict[str, dict[str, str]] = {}
    for ref in references:
        if ref.kind != ReferenceKind.IMPORT:
            continue
        file_path = ref.location.path
        fqcn = ref.target_name.lstrip("\\")
        short = fqcn.rsplit("\\", 1)[-1]
        use_map.setdefault(file_path, {})[short] = fqcn
    return use_map


def _resolve_handler(handler_raw: str, file_path: str, use_map: dict[str, dict[str, str]]) -> tuple[str | None, str | None]:
    if not handler_raw or handler_raw.startswith("closure@") or handler_raw in ("?", "?dynamic"):
        return None, None
    if "::" in handler_raw:
        cls, method = handler_raw.split("::", 1)
    elif "@" in handler_raw:
        cls, method = handler_raw.split("@", 1)
    else:
        cls, method = handler_raw, None
    if method == "?":
        method = None
    resolved = use_map.get(file_path, {}).get(cls, cls)
    return resolved, method


def _resolve_type(type_str: str | None, file_path: str, use_map: dict[str, dict[str, str]]) -> str | None:
    if not type_str:
        return None
    t = type_str.lstrip("?").lstrip("\\")
    if not t:
        return None
    if "\\" in t:
        return t
    return use_map.get(file_path, {}).get(t, t)


def _mass_assignment_finding(symbol, run_id: str) -> Finding:
    loc = symbol.location
    snippet = f"class {symbol.name} {{ ... }} // $guarded/$fillable allow mass assignment of every column"
    fp, fp_loc = compute_fingerprints(  # provisional: index/builder.py applies the recipe last
        category="mass-assignment", cwe="CWE-915", path=loc.path, start_line=loc.start_line, snippet=snippet,
    )
    return Finding(
        id=str(uuid.uuid4()),
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.LARAVEL,
        rule_id="sastrike.laravel.mass-assignment",
        category="mass-assignment",
        title=f"{symbol.name} allows mass assignment of all attributes",
        description=(
            f"Model {symbol.qualified_name} has $guarded=[] with no $fillable allow-list (or "
            "$fillable=['*']), so Model::create()/fill()/update()/forceFill() with raw request "
            "input can set any column, including ones never meant to be user-writable."
        ),
        cwe="CWE-915",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        location=loc,
        snippet=snippet,
        run_id=run_id,
        stack="php-laravel",
        extra={"producer": "sastrike-laravel-index-heuristic"},
    )


def _unauth_route_finding(route, run_id: str) -> Finding:
    loc = route.location
    snippet = f"Route::{'/'.join(m.lower() for m in route.methods)}('{route.path}', {route.handler_raw})"
    fp, fp_loc = compute_fingerprints(  # provisional: index/builder.py applies the recipe last
        category="unauthenticated-mutating-route", cwe="CWE-306", path=loc.path, start_line=loc.start_line,
        snippet=snippet,
    )
    mw = ", ".join(route.middleware) or "none"
    return Finding(
        id=str(uuid.uuid4()),
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=Engine.LARAVEL,
        rule_id="sastrike.laravel.unauthenticated-mutating-route",
        category="unauthenticated-mutating-route",
        title=f"{'/'.join(route.methods)} {route.path} has no auth middleware",
        description=(
            f"Route {'|'.join(route.methods)} {route.path} (handler {route.handler_raw}) sits under an "
            f"admin/api path and performs a mutating HTTP method, but its effective middleware stack "
            f"({mw}) has no auth/auth:*/sanctum/can:/verified/signed guard."
        ),
        cwe="CWE-306",
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        location=loc,
        snippet=snippet,
        run_id=run_id,
        stack="php-laravel",
        extra={"producer": "sastrike-laravel-index-heuristic"},
    )
