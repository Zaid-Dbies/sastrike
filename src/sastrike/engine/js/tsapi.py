"""`tsapi` indexer adapter: runs the `sidecars/ts-index` Node/TypeScript-compiler-API program over the
JS/TS/JSX/TSX files in scope and converts its JSONL output into contract models.

The sidecar never runs against the repo's own `sidecars/ts-index` directory at runtime: its
package.json/lock/index.mjs/patterns.json are copied into `ctx.cache_dir/ts-index` and `npm ci` runs
there (so a target's own `node_modules` / npm config can never interfere, and repeated runs against the
same target reuse the installed `node_modules`).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import ClassVar

from sastrike.contracts.codeindex import (
    CoverageEntry,
    CoverageStatus,
    MiddlewareInfo,
    Reference,
    ReferenceKind,
    Route,
    Symbol,
    SymbolKind,
    TaintNode,
)
from sastrike.contracts.finding import Confidence, Location
from sastrike.contracts.index import Language, Stack
from sastrike.engine.base import (
    EngineContext,
    EngineResult,
    communicate_or_kill,
    failed_run,
    finish_run,
    select_files,
    spawn_in_session,
    started_run,
)
from sastrike.engine.js.patterns import MIDDLEWARE_DIRS, MIDDLEWARE_NAME_PREFIXES
from sastrike.index import ids

_CONF = {"high": Confidence.HIGH, "medium": Confidence.MEDIUM, "low": Confidence.LOW}
_SYMBOL_KIND = {
    "module": SymbolKind.MODULE,
    "class": SymbolKind.CLASS,
    "function": SymbolKind.FUNCTION,
    "method": SymbolKind.METHOD,
    "component": SymbolKind.COMPONENT,
}
_REF_KIND = {
    "call": ReferenceKind.CALL,
    "new": ReferenceKind.NEW,
    "import": ReferenceKind.IMPORT,
    "extends": ReferenceKind.EXTENDS,
    "implements": ReferenceKind.IMPLEMENTS,
}
_CHUNK_SIZE = 800
_AUTH_KEYWORDS = ("auth", "login", "passport", "ensure", "permission")


def _sidecar_source_dir() -> Path:
    # src/sastrike/engine/js/tsapi.py -> repo root is 4 parents up.
    return Path(__file__).resolve().parents[4] / "sidecars" / "ts-index"


class TsApiIndexer:
    """`tsapi` — indexer role. Requires `node` (and, on first use per target, `npm`) on PATH."""

    name = "tsapi"
    role = "indexer"
    languages: ClassVar[set[Language]] = {Language.JAVASCRIPT, Language.TYPESCRIPT, Language.JSX, Language.TSX}
    stacks: ClassVar[set[Stack] | None] = None

    def available(self) -> tuple[bool, str]:
        node = shutil.which("node")
        if not node:
            return False, "node not found on PATH"
        try:
            out = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=15, check=False)
            version = (out.stdout or out.stderr or "").strip()
            return True, version or "node (version unknown)"
        except (OSError, subprocess.SubprocessError) as exc:  # never raise out of available()
            return False, f"node unavailable: {exc}"

    async def run(self, ctx: EngineContext) -> EngineResult:
        files = select_files(ctx.files, self.languages, self.stacks)
        started = started_run(self.name, None, len(files))
        if not files:
            return EngineResult(run=finish_run(started, exit_code=0, findings=0))

        ok, version = self.available()
        if not ok:
            return EngineResult(run=failed_run(self.name, None, len(files), version))

        try:
            sidecar_dir = await self._ensure_sidecar(ctx)
        except (OSError, RuntimeError, TimeoutError) as exc:
            return EngineResult(run=failed_run(self.name, None, len(files), f"sidecar setup failed: {exc}"))

        file_stack = {f.path: (f.stack or Stack.JS_GENERIC) for f in files}
        file_lang = {f.path: f.language for f in files}

        ctx.out_dir.mkdir(parents=True, exist_ok=True)
        node = shutil.which("node")
        timeout_s = float(ctx.config.get("timeout_s", 600))
        chunks = [files[i : i + _CHUNK_SIZE] for i in range(0, len(files), _CHUNK_SIZE)]
        raw_records: list[dict] = []
        errors: list[str] = []
        out_paths: list[str] = []

        for idx, chunk in enumerate(chunks):
            listfile = ctx.out_dir / f"files.{idx}.txt"
            listfile.write_text("\n".join(f.path for f in chunk), encoding="utf-8")
            outfile = ctx.out_dir / f"out.{idx}.jsonl"
            cmd = [
                node,
                str(sidecar_dir / "index.mjs"),
                "--root",
                str(ctx.target_root),
                "--files",
                str(listfile),
                "--out",
                str(outfile),
                "--patterns",
                str(sidecar_dir / "patterns.json"),
            ]
            try:
                proc = await spawn_in_session(*cmd)
                _stdout, stderr = await communicate_or_kill(proc, timeout_s)
                if proc.returncode != 0:
                    errors.append(f"chunk {idx} exit {proc.returncode}: {stderr.decode('utf-8', 'replace')[:300]}")
            except TimeoutError:
                errors.append(f"chunk {idx}: timed out after {timeout_s}s")
                continue
            except OSError as exc:
                errors.append(f"chunk {idx}: {exc}")
                continue

            if outfile.exists():
                try:
                    out_paths.append(str(outfile.relative_to(ctx.run_dir)))
                except ValueError:
                    out_paths.append(str(outfile))
                with outfile.open(encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            raw_records.append(json.loads(line))
                        except json.JSONDecodeError:
                            errors.append(f"chunk {idx}: unparseable JSONL line")

        symbols, references, taint_nodes, coverage, route_raw, sym_by_qname, import_targets = self._convert(raw_records, file_stack, file_lang)
        name_index = self._name_index(sym_by_qname)
        routes, middleware = self._build_routes(route_raw, name_index, import_targets, file_stack)

        error = "; ".join(errors) if errors else None
        run = finish_run(started, exit_code=0 if not errors else 1, findings=0, output_path=out_paths[0] if out_paths else None, error=error)
        run = run.model_copy(update={"version": version, "sandbox": "node-sidecar"})
        return EngineResult(run=run, symbols=symbols, references=references, taint_nodes=taint_nodes, routes=routes, middleware=middleware, coverage=coverage)

    # ------------------------------------------------------------------------------ sidecar install
    async def _ensure_sidecar(self, ctx: EngineContext) -> Path:
        src = _sidecar_source_dir()
        dest = ctx.cache_dir / "ts-index"
        dest.mkdir(parents=True, exist_ok=True)
        for name in ("package.json", "package-lock.json", "index.mjs", "patterns.json"):
            shutil.copy2(src / name, dest / name)

        lock_hash = hashlib.sha256((dest / "package-lock.json").read_bytes()).hexdigest()
        marker = dest / ".install_hash"
        installed = (dest / "node_modules" / "typescript").exists()
        up_to_date = marker.exists() and marker.read_text().strip() == lock_hash
        if not (installed and up_to_date):
            npm = shutil.which("npm")
            if not npm:
                raise RuntimeError("npm not found on PATH (required once per cache dir to install the sidecar)")
            proc = await spawn_in_session(npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund", cwd=str(dest))
            stdout, stderr = await communicate_or_kill(proc, float(ctx.config.get("npm_ci_timeout_s", 300)))
            if proc.returncode != 0:
                raise RuntimeError(f"npm ci failed: {stderr.decode('utf-8', 'replace')[:500] or stdout.decode('utf-8', 'replace')[:500]}")
            marker.write_text(lock_hash)
        return dest

    # ------------------------------------------------------------------------------ JSONL -> contracts
    def _convert(
        self, raw: list[dict], file_stack: dict[str, Stack], file_lang: dict[str, Language]
    ) -> tuple[list[Symbol], list[Reference], list[TaintNode], list[CoverageEntry], list[dict], dict[str, Symbol], dict[tuple[str, str], str]]:
        symbols: list[Symbol] = []
        references: list[Reference] = []
        taint_nodes: list[TaintNode] = []
        coverage: list[CoverageEntry] = []
        route_raw: list[dict] = []
        sym_by_qname: dict[str, Symbol] = {}
        import_targets: dict[tuple[str, str], str] = {}

        for rec in raw:
            t = rec.get("t")
            if t == "parse_failed":
                p = rec.get("path", "")
                coverage.append(
                    CoverageEntry(
                        path=p,
                        language=file_lang.get(p, Language.OTHER),
                        stack=file_stack.get(p),
                        status=CoverageStatus.PARSE_FAILED,
                        parser=self.name,
                        reason=rec.get("error"),
                    )
                )
                continue
            if t == "route":
                route_raw.append(rec)
                continue

            path = rec.get("path")
            stack = file_stack.get(path)
            start = rec.get("start", 1)
            end = rec.get("end") or start
            loc = Location(path=path, start_line=start, end_line=end)

            if t == "symbol":
                kind = _SYMBOL_KIND.get(rec["kind"], SymbolKind.FUNCTION)
                sid = ids.symbol_id(stack, path, kind.value, rec["qname"], start)
                parent = sym_by_qname.get(rec.get("parent_qname") or "")
                sym = Symbol(
                    id=sid,
                    stack=stack,
                    language=file_lang.get(path, Language.JAVASCRIPT),
                    kind=kind,
                    name=rec["name"],
                    qualified_name=rec["qname"],
                    location=loc,
                    parent_id=parent.id if parent else None,
                    signature=rec.get("signature"),
                    modifiers=rec.get("modifiers") or [],
                    attrs=rec.get("attrs") or {},
                    parser="tsapi",
                )
                symbols.append(sym)
                sym_by_qname[rec["qname"]] = sym
            elif t == "ref":
                rkind = _REF_KIND.get(rec["kind"], ReferenceKind.CALL)
                from_sym = sym_by_qname.get(rec.get("from_qname") or "")
                from_id = from_sym.id if from_sym else None
                references.append(
                    Reference(
                        id=ids.ref_id(rkind, from_id, rec["target"], path, start),
                        kind=rkind,
                        from_symbol_id=from_id,
                        target_name=rec["target"],
                        location=loc,
                        args_summary=rec.get("args"),
                    )
                )
                if rkind == ReferenceKind.IMPORT and rec.get("target"):
                    # local binding name -> best-effort-qualified target, so route-handler refs that
                    # were imported (the common `import { login } from './routes/login'` shape) can be
                    # resolved precisely instead of via the ambiguous global unique-simple-name fallback.
                    args = rec.get("args") or ""
                    if args.startswith("as "):
                        local = args[3:].split(" ")[0]
                    else:
                        local = rec["target"].rsplit(".", 1)[-1]
                    if local:
                        import_targets[(path, local)] = rec["target"]
            elif t == "taint":
                from_sym = sym_by_qname.get(rec.get("from_qname") or "")
                taint_nodes.append(
                    TaintNode(
                        id=ids.node_id(path, start, None, rec["role"], rec["sub_kind"]),
                        role=rec["role"],
                        sub_kind=rec["sub_kind"],
                        location=loc,
                        symbol_id=from_sym.id if from_sym else None,
                        snippet=rec.get("snippet", ""),
                        pattern_id=rec["pattern_id"],
                        engine="tsapi",
                        confidence=_CONF.get(rec.get("confidence", "high"), Confidence.HIGH),
                        attrs=rec.get("attrs") or {},
                    )
                )
        return symbols, references, taint_nodes, coverage, route_raw, sym_by_qname, import_targets

    @staticmethod
    def _name_index(sym_by_qname: dict[str, Symbol]) -> dict[str, dict]:
        by_simple: dict[str, list[Symbol]] = {}
        for sym in sym_by_qname.values():
            by_simple.setdefault(sym.name, []).append(sym)
        unique = {name: syms[0] for name, syms in by_simple.items() if len(syms) == 1}
        return {"by_qname": sym_by_qname, "by_simple": unique}

    @staticmethod
    def _resolve_ref(callee_text: str | None, file: str, import_targets: dict[tuple[str, str], str], name_index: dict[str, dict]) -> Symbol | None:
        """Resolve a dotted callee/identifier text written in `file` to a Symbol: this file's own
        import bindings first (precise -- e.g. `security.isAuthorized` after
        `import * as security from './lib/insecurity'` -> "lib.insecurity.isAuthorized"), falling back
        to the ambiguous global unique-simple-name index only when nothing was imported under that name."""
        if not callee_text:
            return None
        first, _, rest = callee_text.partition(".")
        base_qname = import_targets.get((file, first))
        if base_qname:
            qname = f"{base_qname}.{rest}" if rest else base_qname
            sym = name_index["by_qname"].get(qname)
            if sym is not None:
                return sym
        return name_index["by_simple"].get(callee_text.rsplit(".", 1)[-1])

    @staticmethod
    def _is_middleware(callee_text: str | None, sym: Symbol | None) -> bool:
        """A resolved call is treated as a middleware/guard factory (never the route's handler) when its
        symbol lives under a configured middleware directory, or its name matches a middleware-ish
        prefix (see `sastrike.engine.js.patterns.MIDDLEWARE_DIRS` / `MIDDLEWARE_NAME_PREFIXES`). An
        UNRESOLVED call (e.g. to an external npm package) is always middleware too -- there is nothing
        of ours to bind to."""
        if sym is None:
            return True
        name = (callee_text or "").rsplit(".", 1)[-1]
        if any(name.lower().startswith(p) for p in MIDDLEWARE_NAME_PREFIXES):
            return True
        return any(sym.location.path.startswith(d) for d in MIDDLEWARE_DIRS)

    def _classify_handler_args(
        self, handler_args: list[dict], file: str, import_targets: dict[tuple[str, str], str], name_index: dict[str, dict]
    ) -> tuple[str, Symbol | None, list[str]]:
        """-> (handler_raw text, handler symbol or None, middleware names). See the coordinator note in
        `sidecars/ts-index/index.mjs` (`describeHandlerArg`) for the record shapes consumed here."""
        good_calls: list[tuple[str, Symbol]] = []  # (text, symbol) for call args that resolved to a real (non-middleware) handler
        middleware_names: list[str] = []
        non_call_args: list[dict] = []

        for arg in handler_args:
            if arg["kind"] == "call":
                chain = arg.get("chain") or []
                resolved: tuple[str, Symbol] | None = None
                for level in chain:
                    sym = self._resolve_ref(level.get("calleeText"), file, import_targets, name_index)
                    if sym is not None and not self._is_middleware(level.get("calleeText"), sym):
                        resolved = (level["text"], sym)
                        break
                if resolved:
                    good_calls.append(resolved)
                else:
                    name = ((chain[0]["calleeText"] if chain else None) or "").rsplit(".", 1)[-1]
                    if name:
                        middleware_names.append(name)
            else:
                non_call_args.append(arg)

        if good_calls:
            handler_text, sym = good_calls[-1]
            for text, s in good_calls[:-1]:
                middleware_names.append(s.name)
            return handler_text, sym, middleware_names

        if non_call_args:
            last = non_call_args[-1]
            for other in non_call_args[:-1]:
                name = (other.get("calleeText") or "").rsplit(".", 1)[-1]
                if name:
                    middleware_names.append(name)
            if last["kind"] == "inline_function":
                return last["text"], None, middleware_names
            sym = self._resolve_ref(last.get("calleeText"), file, import_targets, name_index)
            return last["text"], sym, middleware_names

        # every handler-position arg was a call and none qualified as a real handler: middleware-only
        # registration (e.g. `app.get('/api/Users', security.isAuthorized())`, guarding a route actually
        # served elsewhere -- e.g. by an auto-CRUD library). Per the frozen Route contract there is no
        # `attrs` field to flag this explicitly; `handler_symbol_id=None` + a populated `middleware` list
        # IS the signal (see the function docstring / adapter report for the full explanation).
        if handler_args:
            last_arg = handler_args[-1]
            last_text = last_arg["chain"][0]["text"] if last_arg["kind"] == "call" and last_arg.get("chain") else last_arg.get("text", "")
        else:
            last_text = ""
        return last_text, None, middleware_names

    def _build_routes(
        self, route_raw: list[dict], name_index: dict[str, dict], import_targets: dict[tuple[str, str], str], file_stack: dict[str, Stack]
    ) -> tuple[list[Route], list[MiddlewareInfo]]:
        routes: list[Route] = []
        middleware: list[MiddlewareInfo] = []
        for rec in route_raw:
            path = rec["file"]
            stack = file_stack.get(path) or Stack.JS_GENERIC
            methods = rec["methods"]
            route_path = rec["path"]
            start = rec.get("start", 1)
            end = rec.get("end") or start

            if rec.get("handler_ref_qname"):
                # NestJS decorator route: already resolved directly to its own method symbol.
                sym = name_index["by_qname"].get(rec["handler_ref_qname"])
                handler_text = rec["handler_text"]
                mw_names: list[str] = []
            elif "handler_args" in rec:
                handler_text, sym, mw_names = self._classify_handler_args(rec["handler_args"], path, import_targets, name_index)
            else:
                # router-mount record (`app.use(prefix, router)`) -- descriptive only, never bound.
                sym = None
                handler_text = rec.get("handler_text", "")
                mw_names = []

            handler_symbol_id = sym.id if sym else None

            for m in mw_names:
                lname = m.lower()
                if any(k in lname for k in _AUTH_KEYWORDS):
                    category = "auth"
                elif "csrf" in lname:
                    category = "csrf"
                else:
                    category = "other"
                middleware.append(MiddlewareInfo(alias=m, symbol_id=None, category=category))

            auth_required = True if any(any(k in m.lower() for k in _AUTH_KEYWORDS) for m in mw_names) else None
            routes.append(
                Route(
                    id=ids.route_id(stack, methods, route_path, path, start),
                    stack=stack,
                    methods=methods,
                    path=route_path,
                    name=None,
                    handler_raw=handler_text,
                    handler_symbol_id=handler_symbol_id,
                    middleware=mw_names,
                    params=rec.get("path_params") or [],
                    route_model_bindings={},
                    location=Location(path=path, start_line=start, end_line=end),
                    auth_required=auth_required,
                )
            )
        return routes, middleware
