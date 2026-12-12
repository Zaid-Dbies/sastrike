"""`python-ast` indexer adapter: stdlib `ast` based symbols/references/taint-nodes for Python.

No third-party parser dependency. Framework route extraction (Flask/Django/FastAPI) lives in
`frameworks.py`; taint pattern tables live in `patterns.py`. This module owns the single per-file AST
walk that produces Symbol/Reference/TaintNode rows, then hands each parsed file to `frameworks.py` for
route/middleware extraction.
"""

from __future__ import annotations

import ast
import platform
from dataclasses import dataclass, field
from typing import Any, ClassVar

from sastrike.contracts.codeindex import (
    CoverageEntry,
    CoverageStatus,
    Reference,
    ReferenceKind,
    Symbol,
    SymbolKind,
    TaintNode,
)
from sastrike.contracts.finding import Confidence, Location
from sastrike.contracts.index import AnalysisSetEntry, Language, Stack
from sastrike.engine.base import EngineContext, EngineResult, finish_run, select_files, started_run
from sastrike.engine.python import frameworks, patterns
from sastrike.engine.python.patterns import dotted, match_dotted
from sastrike.index import ids

_CONF = {"high": Confidence.HIGH, "medium": Confidence.MEDIUM, "low": Confidence.LOW}


# ---------------------------------------------------------------------------------- small AST helpers
def _snippet(source: str, node: ast.AST) -> str:
    seg = ast.get_source_segment(source, node)
    if seg is None:
        lines = source.splitlines()
        idx = getattr(node, "lineno", 1) - 1
        seg = lines[idx] if 0 <= idx < len(lines) else ""
    return seg.strip()[:1000]


def _module_qualname(path: str) -> str:
    p = path.removesuffix(".py")
    parts = [seg for seg in p.split("/") if seg]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else "module"


def _params(args: ast.arguments) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def _add(a: ast.arg, prefix: str = "") -> None:
        ann = ast.unparse(a.annotation) if a.annotation is not None else None
        out.append({"name": f"{prefix}{a.arg}", "annotation": ann})

    for a in list(args.posonlyargs) + list(args.args):
        _add(a)
    if args.vararg:
        _add(args.vararg, "*")
    for a in args.kwonlyargs:
        _add(a)
    if args.kwarg:
        _add(args.kwarg, "**")
    return out


def _signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    try:
        return ast.unparse(node.args)
    except (TypeError, ValueError, RecursionError):
        return ", ".join(a.arg for a in node.args.args)


@dataclass
class FunctionRecord:
    """One def collected during the walk; handed to frameworks.py for route/decorator analysis."""

    node: ast.FunctionDef | ast.AsyncFunctionDef
    symbol: Symbol
    decorators: list[ast.expr]
    container: str  # 'module' | 'class'
    class_name: str | None = None


@dataclass
class ClassRecord:
    node: ast.ClassDef
    symbol: Symbol
    assigns: list[ast.Assign] = field(default_factory=list)  # class-body-level assignments (permission_classes, etc.)


@dataclass
class FileInfo:
    path: str
    stack: Stack | None
    tree: ast.Module
    source: str
    module_symbol: Symbol
    functions: list[FunctionRecord]
    classes: list[ClassRecord]
    module_assigns: list[ast.Assign]  # module-level assignments (app = Flask(__name__), urlpatterns = [...], router = APIRouter(...))
    symbols: list[Symbol]
    references: list[Reference]
    taint_nodes: list[TaintNode]


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: str, stack: Stack | None, source: str) -> None:
        self.path = path
        self.stack = stack
        self.source = source
        self.symbols: list[Symbol] = []
        self.references: list[Reference] = []
        self.taint_nodes: list[TaintNode] = []
        self.functions: list[FunctionRecord] = []
        self.classes: list[ClassRecord] = []
        self.module_assigns: list[ast.Assign] = []
        self.import_aliases: dict[str, str] = {}
        self._qual_stack: list[str] = [_module_qualname(path)]
        self._parent_stack: list[str] = []
        self._func_stack: list[str] = []
        self._container_stack: list[str] = ["module"]
        self._current_class_name: list[str | None] = [None]
        self.module_symbol = self._make_symbol(
            SymbolKind.MODULE, self._qual_stack[0].rsplit(".", 1)[-1], self._qual_stack[0], None, 1, 1, parent_id=None
        )
        self._parent_stack.append(self.module_symbol.id)

    # -- id / symbol plumbing ---------------------------------------------------------------
    def _resolve_dotted(self, node: ast.AST | None) -> str | None:
        raw = dotted(node)
        if raw is None:
            return None
        parts = raw.split(".")
        first = parts[0]
        if first in self.import_aliases:
            resolved = self.import_aliases[first]
            return resolved if len(parts) == 1 else f"{resolved}.{'.'.join(parts[1:])}"
        return raw

    def _enclosing_id(self) -> str:
        return self._func_stack[-1] if self._func_stack else self._parent_stack[-1]

    def _loc(self, node: ast.AST, end_line: int | None = None) -> Location:
        return Location(
            path=self.path,
            start_line=getattr(node, "lineno", 1),
            end_line=end_line or getattr(node, "end_lineno", getattr(node, "lineno", 1)),
            start_col=(node.col_offset + 1) if getattr(node, "col_offset", None) is not None else None,
            symbol=self._qual_stack[-1],
        )

    def _make_symbol(
        self,
        kind: SymbolKind,
        name: str,
        qualified_name: str,
        node: ast.AST | None,
        start_line: int,
        end_line: int,
        *,
        parent_id: str | None,
        signature: str | None = None,
        modifiers: list[str] | None = None,
        attrs: dict[str, Any] | None = None,
    ) -> Symbol:
        loc = Location(path=self.path, start_line=start_line, end_line=end_line, symbol=qualified_name)
        sid = ids.symbol_id(self.stack, self.path, kind.value, qualified_name, start_line)
        sym = Symbol(
            id=sid,
            stack=self.stack,
            language=Language.PYTHON,
            kind=kind,
            name=name,
            qualified_name=qualified_name,
            location=loc,
            parent_id=parent_id,
            signature=signature,
            modifiers=modifiers or [],
            attrs=attrs or {},
            parser="python-ast",
        )
        self.symbols.append(sym)
        return sym

    def _taint(self, role: str, sub_kind: str, node: ast.AST, pattern_id: str, confidence: str, attrs: dict[str, Any] | None = None) -> None:
        col = getattr(node, "col_offset", None)
        nid = ids.node_id(self.path, node.lineno, col, role, sub_kind)
        self.taint_nodes.append(
            TaintNode(
                id=nid,
                role=role,
                sub_kind=sub_kind,
                location=self._loc(node),
                symbol_id=self._enclosing_id(),
                snippet=_snippet(self.source, node),
                pattern_id=pattern_id,
                engine="python-ast",
                confidence=_CONF[confidence],
                attrs=attrs or {},
            )
        )

    # -- imports ------------------------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            self.import_aliases.setdefault(local, alias.asname and alias.name or alias.name)
            self.references.append(
                Reference(
                    id=ids.ref_id(ReferenceKind.IMPORT, self._enclosing_id(), alias.name, self.path, node.lineno),
                    kind=ReferenceKind.IMPORT,
                    from_symbol_id=self._enclosing_id(),
                    target_name=alias.name,
                    location=self._loc(node),
                    args_summary=f"as {alias.asname}" if alias.asname else None,
                )
            )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = ("." * node.level) + (node.module or "")
        for alias in node.names:
            target = f"{module}.{alias.name}" if module else alias.name
            local = alias.asname or alias.name
            self.import_aliases[local] = target
            self.references.append(
                Reference(
                    id=ids.ref_id(ReferenceKind.IMPORT, self._enclosing_id(), target, self.path, node.lineno),
                    kind=ReferenceKind.IMPORT,
                    from_symbol_id=self._enclosing_id(),
                    target_name=target,
                    location=self._loc(node),
                    args_summary=f"as {alias.asname}" if alias.asname else None,
                )
            )
        self.generic_visit(node)

    # -- class / function ----------------------------------------------------------------------
    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        qualname = f"{self._qual_stack[-1]}.{node.name}"
        modifiers = ["decorated"] if node.decorator_list else []
        sym = self._make_symbol(
            SymbolKind.CLASS,
            node.name,
            qualname,
            node,
            node.lineno,
            getattr(node, "end_lineno", node.lineno),
            parent_id=self._parent_stack[-1],
            modifiers=modifiers,
            attrs={"decorators": [self._resolve_dotted(d) or ast.unparse(d) for d in node.decorator_list]},
        )
        for base in node.bases:
            target = self._resolve_dotted(base) or ast.unparse(base)
            self.references.append(
                Reference(
                    id=ids.ref_id(ReferenceKind.EXTENDS, sym.id, target, self.path, node.lineno),
                    kind=ReferenceKind.EXTENDS,
                    from_symbol_id=sym.id,
                    target_name=target,
                    location=self._loc(node),
                )
            )
        record = ClassRecord(node=node, symbol=sym)
        self.classes.append(record)

        self._qual_stack.append(qualname)
        self._parent_stack.append(sym.id)
        self._container_stack.append("class")
        self._current_class_name.append(node.name)
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                record.assigns.append(stmt)
            self.visit(stmt)
        self._current_class_name.pop()
        self._container_stack.pop()
        self._parent_stack.pop()
        self._qual_stack.pop()

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, is_async: bool) -> None:
        qualname = f"{self._qual_stack[-1]}.{node.name}"
        is_method = self._container_stack[-1] == "class"
        kind = SymbolKind.METHOD if is_method else SymbolKind.FUNCTION
        modifiers: list[str] = []
        if is_async:
            modifiers.append("async")
        deco_names = []
        for d in node.decorator_list:
            dn = self._resolve_dotted(d)
            deco_names.append(dn or ast.unparse(d))
            if match_dotted(dn, "staticmethod"):
                modifiers.append("static")
            elif match_dotted(dn, "classmethod"):
                modifiers.append("classmethod")
            elif match_dotted(dn, "property"):
                modifiers.append("property")
        if node.decorator_list:
            modifiers.append("decorated")

        sym = self._make_symbol(
            kind,
            node.name,
            qualname,
            node,
            node.lineno,
            getattr(node, "end_lineno", node.lineno),
            parent_id=self._parent_stack[-1],
            signature=_signature(node),
            modifiers=modifiers,
            attrs={"params": _params(node.args), "decorators": deco_names},
        )
        self.functions.append(
            FunctionRecord(node=node, symbol=sym, decorators=list(node.decorator_list), container=self._container_stack[-1], class_name=self._current_class_name[-1])
        )

        # decorator-based auth guards (@login_required / @permission_required)
        for d in node.decorator_list:
            dn = self._resolve_dotted(d)
            for suffix in patterns.GUARD_DECORATOR_SUFFIXES:
                if match_dotted(dn, suffix):
                    self._taint("guard", "login_required" if "login" in suffix else "permission_required", d, f"python.guard.{suffix}", "high")

        # FastAPI parameter-default sources: def handler(q: str = Query(...))
        all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        all_defaults = list(node.args.defaults) + list(node.args.kw_defaults)
        # Align defaults to their args from the tail (positional) and kwonly list (1:1)
        pos_args = list(node.args.posonlyargs) + list(node.args.args)
        pos_defaults = list(node.args.defaults)
        paired = list(zip(pos_args[len(pos_args) - len(pos_defaults):], pos_defaults)) if pos_defaults else []
        paired += [(a, d) for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults) if d is not None]
        for arg, default in paired:
            if isinstance(default, ast.Call):
                dn = self._resolve_dotted(default.func)
                for pat, spec in patterns.FASTAPI_PARAM_SOURCES.items():
                    if match_dotted(dn, pat):
                        self._taint("source", spec.sub_kind, default, spec.pattern_id, spec.confidence, {"param": arg.arg})
                        break

        self._qual_stack.append(qualname)
        self._parent_stack.append(sym.id)
        self._func_stack.append(sym.id)
        self._container_stack.append("function")
        for stmt in node.body:
            self.visit(stmt)
        self._container_stack.pop()
        self._func_stack.pop()
        self._parent_stack.pop()
        self._qual_stack.pop()
        _ = all_args, all_defaults

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node, is_async=False)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node, is_async=True)

    # -- assignments (module/class level tracked for frameworks.py + DRF guard) ----------------
    def visit_Assign(self, node: ast.Assign) -> None:
        if self._container_stack[-1] == "module":
            self.module_assigns.append(node)
        if (
            self._container_stack[-1] == "class"
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == patterns.DRF_GUARD_ASSIGN_NAME
        ):
            try:
                val = ast.unparse(node.value)[:200]
            except (TypeError, ValueError, RecursionError):
                val = ""
            self._taint("guard", "permission_classes", node, "python.drf.permission_classes", "high", {"value": val})
        self.generic_visit(node)

    # -- attribute access sources / guard ------------------------------------------------------
    def visit_Attribute(self, node: ast.Attribute) -> None:
        # Match on the trailing segment of the (possibly import-alias-resolved) owner, e.g. both
        # `request.args` and `flask.request.args` (after `from flask import request` resolution) or
        # `self.request.GET` (Django CBV) match the ("request", "args"/"GET") table entries.
        owner = self._resolve_dotted(node.value)
        owner_suffix = owner.rsplit(".", 1)[-1] if owner else None
        if owner_suffix and (owner_suffix, node.attr) in patterns.ATTR_SOURCES:
            spec = patterns.ATTR_SOURCES[(owner_suffix, node.attr)]
            self._taint("source", spec.sub_kind, node, spec.pattern_id, spec.confidence)
        if owner_suffix == patterns.GUARD_ATTR[0] and node.attr == patterns.GUARD_ATTR[1]:
            self._taint("guard", "current_user.is_authenticated", node, "python.guard.current_user", "high")
        self.generic_visit(node)

    # -- calls: references + sinks/sources/sanitizers -------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        dn = self._resolve_dotted(node.func)
        raw_text = dn or (ast.unparse(node.func) if isinstance(node.func, (ast.Attribute, ast.Name)) else None)
        if raw_text:
            try:
                args_txt = ", ".join([ast.unparse(a) for a in node.args] + [f"{k.arg}={ast.unparse(k.value)}" for k in node.keywords])
            except (TypeError, ValueError, RecursionError):
                args_txt = ""
            self.references.append(
                Reference(
                    id=ids.ref_id(ReferenceKind.CALL, self._enclosing_id(), raw_text, self.path, node.lineno),
                    kind=ReferenceKind.CALL,
                    from_symbol_id=self._enclosing_id(),
                    target_name=raw_text,
                    location=self._loc(node),
                    args_summary=args_txt[:500] or None,
                )
            )

        if dn:
            self._match_source_call(node, dn)
            self._match_sink_call(node, dn)
            self._match_sanitizer_call(node, dn)

        self.generic_visit(node)

    def _match_source_call(self, node: ast.Call, dn: str) -> None:
        for pat, spec in patterns.CALL_SOURCES.items():
            if match_dotted(dn, pat):
                self._taint("source", spec.sub_kind, node, spec.pattern_id, spec.confidence)
                return

    @staticmethod
    def _is_literal(a: ast.expr) -> bool:
        return isinstance(a, ast.Constant) and isinstance(a.value, (str, bytes))

    def _first_arg_is_literal(self, node: ast.Call) -> bool:
        if not node.args:
            return True
        return self._is_literal(node.args[0])

    def _match_sink_call(self, node: ast.Call, dn: str) -> None:
        # unconditional
        for pat, spec in patterns.UNCONDITIONAL_CALL_SUFFIX_SINKS.items():
            if match_dotted(dn, pat):
                self._taint("sink", spec.sub_kind, node, spec.pattern_id, spec.confidence)
                return

        # os.path.join(base, *parts) -- any positional argument (not just the first) may be tainted.
        if match_dotted(dn, "os.path.join"):
            if any(not self._is_literal(a) for a in node.args):
                spec = patterns.PATH_JOIN_ANY_ARG_SINK
                self._taint("sink", spec.sub_kind, node, spec.pattern_id, spec.confidence)
            return

        # non-literal-arg sinks (bare suffix; dangerous argument is index 0 unless overridden)
        for pat, spec in patterns.NONLITERAL_FIRST_ARG_SINKS.items():
            if not match_dotted(dn, pat):
                continue
            idx = patterns.NONLITERAL_ARG_INDEX.get(pat, 0)
            if len(node.args) <= idx or self._is_literal(node.args[idx]):
                return
            sub_kind = spec.sub_kind
            if (
                pat == "open"
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)
                and any(c in node.args[1].value for c in "wax")
            ):
                sub_kind = "file_write"
            self._taint("sink", sub_kind, node, spec.pattern_id, spec.confidence)
            return

        # yaml.load without SafeLoader
        if match_dotted(dn, "yaml.load"):
            loader_kw = next((kw for kw in node.keywords if kw.arg == "Loader"), None)
            loader_dn = self._resolve_dotted(loader_kw.value) if loader_kw else None
            if not (loader_dn and match_dotted(loader_dn, "SafeLoader")):
                self._taint("sink", patterns.YAML_LOAD.sub_kind, node, patterns.YAML_LOAD.pattern_id, patterns.YAML_LOAD.confidence)
            return

        # subprocess.*
        if dn.startswith(patterns.SUBPROCESS_PREFIX):
            shell_kw = next((kw for kw in node.keywords if kw.arg == "shell"), None)
            shell_true = bool(shell_kw and isinstance(shell_kw.value, ast.Constant) and shell_kw.value.value is True)
            first_is_str_shaped = bool(node.args) and not isinstance(node.args[0], (ast.List, ast.Tuple))
            if shell_true or first_is_str_shaped:
                self._taint("sink", patterns.SUBPROCESS_SPEC.sub_kind, node, patterns.SUBPROCESS_SPEC.pattern_id, patterns.SUBPROCESS_SPEC.confidence)
            return

        # SSRF
        for prefix, spec in patterns.SSRF_DOTTED_PREFIXES.items():
            if dn.startswith(prefix):
                conf = spec.confidence if not self._first_arg_is_literal(node) else "low"
                self._taint("sink", spec.sub_kind, node, spec.pattern_id, conf)
                return
        for pat, spec in patterns.SSRF_EXACT.items():
            if match_dotted(dn, pat):
                conf = spec.confidence if not self._first_arg_is_literal(node) else "low"
                self._taint("sink", spec.sub_kind, node, spec.pattern_id, conf)
                return

        # weak hash
        for pat, spec in patterns.WEAK_HASH_DOTTED.items():
            if match_dotted(dn, pat):
                self._taint("sink", spec.sub_kind, node, spec.pattern_id, spec.confidence)
                return

        # logging.* with a non-literal argument
        suffix = dn.rsplit(".", 1)[-1]
        if dn.startswith("logging.") and suffix in patterns.LOGGING_METHODS:
            if any(not (isinstance(a, ast.Constant) and isinstance(a.value, str)) for a in node.args):
                self._taint("sink", patterns.LOGGING_SPEC.sub_kind, node, patterns.LOGGING_SPEC.pattern_id, patterns.LOGGING_SPEC.confidence)
            return

        # XML entity resolution
        if suffix in patterns.XML_PARSE_SUFFIXES and ("etree" in dn or "lxml" in dn):
            noent = any(
                kw.arg in ("resolve_entities", "no_network") and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if noent:
                self._taint("sink", patterns.XML_PARSE_SPEC.sub_kind, node, patterns.XML_PARSE_SPEC.pattern_id, patterns.XML_PARSE_SPEC.confidence)
            return

        # Template(...).render(...)
        if suffix == "render" and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
            ctor_dn = self._resolve_dotted(node.func.value.func)
            if any(match_dotted(ctor_dn, pat) for pat in patterns.TEMPLATE_CTORS):
                self._taint("sink", patterns.TEMPLATE_RENDER_SPEC.sub_kind, node, patterns.TEMPLATE_RENDER_SPEC.pattern_id, patterns.TEMPLATE_RENDER_SPEC.confidence)

    def _match_sanitizer_call(self, node: ast.Call, dn: str) -> None:
        suffix = dn.rsplit(".", 1)[-1]
        name = patterns.SANITIZER_CALL_SUFFIX.get(suffix)
        if name:
            nid_pattern = f"python.sanitizer.{suffix}"
            self.taint_nodes.append(
                TaintNode(
                    id=ids.node_id(self.path, node.lineno, node.col_offset, "sanitizer", name),
                    role="sanitizer",
                    sub_kind=name,
                    location=self._loc(node),
                    symbol_id=self._enclosing_id(),
                    snippet=_snippet(self.source, node),
                    pattern_id=nid_pattern,
                    engine="python-ast",
                    confidence=Confidence.HIGH,
                    attrs={},
                )
            )


def _resolve_stack(entry: AnalysisSetEntry, source: str) -> Stack | None:
    if entry.stack is not None:
        return entry.stack
    if "django" in source or "from django" in source:
        return Stack.PYTHON_DJANGO
    if "flask" in source or "from flask" in source:
        return Stack.PYTHON_FLASK
    return Stack.PYTHON_GENERIC


class PythonAstIndexer:
    """`python-ast` — indexer role, stdlib-only. Adapter name matches contracts.finding.Engine? No: it is
    an indexer id (see engine/base.py docstring: 'python-ast' is a recognized indexer name)."""

    name = "python-ast"
    role = "indexer"
    languages: ClassVar[set[Language]] = {Language.PYTHON}
    stacks: ClassVar[set[Stack] | None] = None

    def available(self) -> tuple[bool, str]:
        return True, f"python {platform.python_version()} (stdlib ast/tokenize)"

    async def run(self, ctx: EngineContext) -> EngineResult:
        files = select_files(ctx.files, self.languages, self.stacks)
        started = started_run(self.name, None, len(files))

        symbols: list[Symbol] = []
        references: list[Reference] = []
        taint_nodes: list[TaintNode] = []
        coverage: list[CoverageEntry] = []
        file_infos: list[FileInfo] = []

        for f in files:
            full = ctx.target_root / f.path
            try:
                source = full.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=f.path)
            except (SyntaxError, ValueError, OSError, UnicodeDecodeError) as exc:
                coverage.append(
                    CoverageEntry(path=f.path, language=f.language, stack=f.stack, status=CoverageStatus.PARSE_FAILED, parser=self.name, reason=str(exc))
                )
                continue

            file_stack = _resolve_stack(f, source)
            visitor = _Visitor(f.path, file_stack, source)
            visitor.visit(tree)
            symbols.extend(visitor.symbols)
            references.extend(visitor.references)
            taint_nodes.extend(visitor.taint_nodes)
            file_infos.append(
                FileInfo(
                    path=f.path,
                    stack=file_stack,
                    tree=tree,
                    source=source,
                    module_symbol=visitor.module_symbol,
                    functions=visitor.functions,
                    classes=visitor.classes,
                    module_assigns=visitor.module_assigns,
                    symbols=visitor.symbols,
                    references=visitor.references,
                    taint_nodes=visitor.taint_nodes,
                )
            )

        name_index = frameworks.build_name_index(file_infos)
        routes = []
        middleware = []
        for fi in file_infos:
            r, mw, extra_taint = frameworks.extract_routes(fi, name_index)
            routes.extend(r)
            middleware.extend(mw)
            taint_nodes.extend(extra_taint)

        run = finish_run(started, exit_code=0, findings=0, output_path=None)
        return EngineResult(
            run=run,
            symbols=symbols,
            references=references,
            routes=routes,
            middleware=middleware,
            taint_nodes=taint_nodes,
            coverage=coverage,
        )
