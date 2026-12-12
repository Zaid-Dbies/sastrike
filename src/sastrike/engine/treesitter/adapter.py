"""tree-sitter indexer: baseline symbols/references/taint-nodes for PHP, Python, JS/TS/JSX/TSX.

Uses `tree-sitter-language-pack` grammars. Blade is intentionally NOT handled here (the PHP engine
owns `.blade.php` via the php-index sidecar). One adapter instance is stateless; all mutable state lives in
the per-file `_Walker`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

from tree_sitter import Node
from tree_sitter_language_pack import get_parser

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
from sastrike.engine.base import (
    EngineContext,
    EngineResult,
    EngineRole,
    failed_run,
    finish_run,
    started_run,
)
from sastrike.engine.treesitter import queries as q
from sastrike.engine.treesitter.patterns import (
    JS_PROPERTY_RULES,
    JSX_ATTR_RULES,
    PHP_ECHO_PATTERN_ID,
    RULES_BY_LANGUAGE,
    SUPERGLOBAL_RULES,
    CallRule,
)
from sastrike.index.ids import node_id, ref_id, symbol_id
from sastrike.logging import get_logger

log = get_logger(__name__)

LANG_GRAMMAR: dict[Language, str] = {
    Language.PHP: "php",
    Language.PYTHON: "python",
    Language.JAVASCRIPT: "javascript",
    Language.JSX: "javascript",
    Language.TYPESCRIPT: "typescript",
    Language.TSX: "tsx",
}


def _args_node(node: Node) -> Node | None:
    a = _field(node, "arguments")
    if a is not None:
        return a
    for c in node.children:
        if c.type == "arguments":
            return c
    return None


def _decode(b: bytes) -> str:
    return b.decode("utf-8", "replace")


_SRC: bytes = b""  # set per file by _Walker; see _txt()


def _field(node, name: str):
    """Child by field name via a TreeCursor. `Node.child_by_field_name` returns dangling nodes on some
    error-recovered TypeScript trees with py-tree-sitter 0.26 (segfault, reproduced on a real-world app);
    the cursor path is safe."""
    cur = node.walk()
    if not cur.goto_first_child():
        return None
    while True:
        if cur.field_name == name:
            return cur.node
        if not cur.goto_next_sibling():
            return None


def _txt(node) -> bytes:
    """Source bytes of a node, sliced from the file buffer. Never use `_txt(Node)`: py-tree-sitter 0.26
    segfaults on it for some nodes inside error-recovered TypeScript trees (reproduced on 53 files of
    one real-world app); byte-offset slicing is always safe."""
    return _SRC[node.start_byte:node.end_byte]


def _string_value(node: Node) -> str | None:
    """Best-effort decoded value of a PHP/Python/JS string literal node, else None."""
    if node.type in ("string", "encapsed_string"):
        parts = [_txt(c) for c in node.children if c.type == "string_content"]
        if parts:
            return _decode(b"".join(parts))
        txt = _decode(_txt(node))
        return txt.strip("'\"")
    if node.type in ("string_literal", "template_string"):
        txt = _decode(_txt(node))
        return txt.strip("'\"`")
    return None


class _Scope:
    __slots__ = ("kind", "qname", "sep", "symbol_id")

    def __init__(self, kind: str, symbol_id_: str | None, qname: str, sep: str) -> None:
        self.kind = kind
        self.symbol_id = symbol_id_
        self.qname = qname
        self.sep = sep


class _Walker:
    def __init__(self, *, language: Language, file: str, stack: Stack | None, src: bytes, parser_name: str) -> None:
        self.language = language
        self.file = file
        self.stack = stack
        self.src = src
        global _SRC
        _SRC = src  # _txt() slices this buffer; walkers are used one file at a time per process
        self.parser_name = parser_name
        self.lines = _decode(src).splitlines()
        self.symbols: list[Symbol] = []
        self.references: list[Reference] = []
        self.taint_nodes: list[TaintNode] = []
        self.scopes: list[_Scope] = []
        module_prefix = self._module_prefix()
        self.scopes.append(_Scope("module", None, module_prefix, "." if language == Language.PYTHON else "::"))
        self.rules: list[CallRule] = RULES_BY_LANGUAGE.get(language, [])

    # ---------------------------------------------------------------- helpers

    def _module_prefix(self) -> str:
        if self.language == Language.PYTHON:
            p = self.file.removesuffix(".py")
            return p.replace("/", ".")
        return self.file

    def _loc(self, node: Node, *, symbol: str | None = None) -> Location:
        return Location(
            path=self.file,
            start_line=node.start_point.row + 1,
            end_line=node.end_point.row + 1,
            start_col=node.start_point.column + 1,
            end_col=max(node.end_point.column, 0) + 1,
            symbol=symbol,
        )

    def _snippet(self, node: Node) -> str:
        line = node.start_point.row
        if 0 <= line < len(self.lines):
            return self.lines[line][:1000]
        return _decode(_txt(node))[:1000]

    @property
    def _cur(self) -> _Scope:
        return self.scopes[-1]

    def _enclosing_function_id(self) -> str | None:
        for scope in reversed(self.scopes):
            if scope.kind in ("function", "method"):
                return scope.symbol_id
        return None

    def _new_symbol(self, *, kind: SymbolKind, name: str, node: Node, parent_id: str | None,
                     signature: str | None = None, modifiers: list[str] | None = None,
                     attrs: dict[str, Any] | None = None) -> Symbol:
        qn = f"{self._cur.qname}{self._cur.sep}{name}" if self._cur.qname else name
        sid = symbol_id(self.stack, self.file, kind.value, qn, node.start_point.row + 1)
        sym = Symbol(
            id=sid, stack=self.stack, language=self.language, kind=kind, name=name, qualified_name=qn,
            location=self._loc(node), parent_id=parent_id, signature=signature, modifiers=modifiers or [],
            attrs=attrs or {}, parser=self.parser_name,
        )
        self.symbols.append(sym)
        return sym

    def _add_ref(self, *, kind: ReferenceKind, target_name: str, node: Node, args_summary: str | None = None) -> Reference:
        from_id = self._enclosing_function_id() or self._cur.symbol_id
        rid = ref_id(kind.value, from_id, target_name, self.file, node.start_point.row + 1)
        ref = Reference(
            id=rid, kind=kind, from_symbol_id=from_id, target_name=target_name, location=self._loc(node),
            args_summary=(args_summary or "")[:500] or None,
        )
        self.references.append(ref)
        return ref

    def _add_taint(self, *, role: str, sub_kind: str, node: Node, pattern_id: str, confidence: Confidence,
                    attrs: dict[str, Any] | None = None) -> None:
        nid = node_id(self.file, node.start_point.row + 1, node.start_point.column, role, sub_kind)
        t = TaintNode(
            id=nid, role=role, sub_kind=sub_kind, location=self._loc(node), symbol_id=self._enclosing_function_id(),
            snippet=self._snippet(node), pattern_id=pattern_id, engine=self.parser_name, confidence=confidence,
            attrs=attrs or {},
        )
        self.taint_nodes.append(t)

    def _match_call(self, callee_text: str, args_text: str, node: Node) -> None:
        for rule in self.rules:
            if not rule.name_re.search(callee_text):
                continue
            if rule.arg_re is not None and not rule.arg_re.search(args_text):
                continue
            self._add_taint(role=rule.role, sub_kind=rule.sub_kind, node=node, pattern_id=rule.pattern_id,
                             confidence=rule.confidence, attrs={"callee": callee_text})

    # ---------------------------------------------------------------- entry point

    def walk(self, root: Node) -> None:
        if self.language == Language.PHP:
            self._walk_php(root)
        elif self.language == Language.PYTHON:
            self._walk_python(root)
        else:
            self._walk_js(root)

    # ---------------------------------------------------------------- PHP

    def _walk_php(self, node: Node) -> None:
        t = node.type
        cfg = q.PHP

        if t in cfg.namespace:
            name_node = _field(node, "name")
            ns = _decode(_txt(name_node)) if name_node else ""
            body = next((c for c in node.children if c.type == "declaration_list"), None)
            if body is not None:
                # block form: `namespace X { ... }` — scoped to the block only
                self.scopes.append(_Scope("namespace", None, ns, "\\"))
                for c in body.children:
                    self._walk_php(c)
                self.scopes.pop()
            else:
                # semicolon form: `namespace X;` — applies to the rest of the file, so mutate the
                # module-level (root) scope in place rather than push/pop around zero children.
                self.scopes[0].qname = ns
                self.scopes[0].sep = "\\"
            return

        if t in cfg.class_like:
            name_node = _field(node, "name")
            name = _decode(_txt(name_node)) if name_node else "?"
            kind = {
                "class_declaration": SymbolKind.CLASS,
                "interface_declaration": SymbolKind.INTERFACE,
                "trait_declaration": SymbolKind.TRAIT,
            }[t]
            sym = self._new_symbol(kind=kind, name=name, node=node, parent_id=self._cur.symbol_id)
            for c in node.children:
                if c.type in cfg.extends_containers:
                    for nc in c.named_children:
                        if nc.type in ("name", "qualified_name"):
                            self._add_ref(kind=ReferenceKind.EXTENDS, target_name=_decode(_txt(nc)), node=c)
                if c.type in cfg.implements_containers:
                    for nc in c.named_children:
                        if nc.type in ("name", "qualified_name"):
                            self._add_ref(kind=ReferenceKind.IMPLEMENTS, target_name=_decode(_txt(nc)), node=c)
            self.scopes.append(_Scope("class", sym.id, sym.qualified_name, "::"))
            for c in node.children:
                self._walk_php(c)
            self.scopes.pop()
            return

        if t in cfg.method_like or t in cfg.function_like:
            name_node = _field(node, "name")
            name = _decode(_txt(name_node)) if name_node else "?"
            kind = SymbolKind.METHOD if t in cfg.method_like else SymbolKind.FUNCTION
            params = _field(node, "parameters")
            mods = [_txt(c).decode() for c in node.children if c.type == "visibility_modifier"]
            sym = self._new_symbol(kind=kind, name=name, node=node, parent_id=self._cur.symbol_id,
                                    signature=_decode(_txt(params)) if params else None, modifiers=mods)
            self.scopes.append(_Scope("method" if kind == SymbolKind.METHOD else "function", sym.id,
                                       sym.qualified_name, "::"))
            for c in node.children:
                self._walk_php(c)
            self.scopes.pop()
            return

        if t in cfg.property_like:
            for c in node.named_children:
                if c.type == "property_element":
                    vn = c.named_children[0] if c.named_children else None
                    name = _decode(_txt(vn)).lstrip("$") if vn else "?"
                    self._new_symbol(kind=SymbolKind.PROPERTY, name=name, node=c, parent_id=self._cur.symbol_id)
            return

        if t in cfg.const_like:
            for c in node.named_children:
                if c.type == "const_element":
                    nn = c.named_children[0] if c.named_children else None
                    name = _decode(_txt(nn)) if nn else "?"
                    self._new_symbol(kind=SymbolKind.CONSTANT, name=name, node=c, parent_id=self._cur.symbol_id)
            return

        if t in cfg.use_trait:
            for c in node.named_children:
                if c.type in ("name", "qualified_name"):
                    self._add_ref(kind=ReferenceKind.USES_TRAIT, target_name=_decode(_txt(c)), node=node)
            return

        if t in cfg.import_like:
            self._php_import(node)
            return

        if t in cfg.new_like:
            args = _args_node(node)
            name_node = None
            for c in node.children:
                if c.type in ("name", "qualified_name"):
                    name_node = c
                    break
            name = _decode(_txt(name_node)) if name_node else _decode(_txt(node))
            self._add_ref(kind=ReferenceKind.NEW, target_name=name, node=node,
                          args_summary=_decode(_txt(args)) if args else None)
            if args:
                for c in args.children:
                    self._walk_php(c)
            return

        if t in cfg.call_like:
            args = _args_node(node)
            callee = self.src[node.start_byte:args.start_byte].decode("utf-8", "replace").strip() if args else _decode(_txt(node))
            args_text = _decode(_txt(args)) if args else ""
            if callee == "view":
                view_name = None
                if args and args.named_children:
                    first_arg = args.named_children[0]
                    inner = first_arg.named_children[0] if first_arg.named_children else first_arg
                    view_name = _string_value(inner)
                self._add_ref(kind=ReferenceKind.RENDERS_VIEW, target_name=view_name or "?", node=node,
                              args_summary=args_text)
            else:
                kind = ReferenceKind.STATIC_ACCESS if node.type == "scoped_call_expression" else ReferenceKind.CALL
                self._add_ref(kind=kind, target_name=callee, node=node, args_summary=args_text)
            self._match_call(callee, args_text, node)
            if args:
                for c in args.children:
                    self._walk_php(c)
            return

        if t in cfg.echo_like:
            for c in node.named_children:
                if _string_value(c) is None:
                    self._add_taint(role="sink", sub_kind="raw_html", node=c, pattern_id=PHP_ECHO_PATTERN_ID,
                                     confidence=Confidence.LOW, attrs={"stmt": t})
            for c in node.children:
                self._walk_php(c)
            return

        if t in cfg.variable_like:
            text = _decode(_txt(node))
            if text in SUPERGLOBAL_RULES:
                sub_kind, conf = SUPERGLOBAL_RULES[text]
                self._add_taint(role="source", sub_kind=sub_kind, node=node, pattern_id=f"php.superglobal.{text}",
                                 confidence=conf)
            return

        for c in node.children:
            self._walk_php(c)

    def _php_import(self, node: Node) -> None:
        for clause in node.named_children:
            if clause.type != "namespace_use_clause":
                continue
            qn_node = None
            alias_node = None
            for c in clause.named_children:
                if c.type in ("qualified_name", "name"):
                    qn_node = c
                elif c.type == "namespace_aliasing_clause":
                    for ac in c.named_children:
                        if ac.type == "name":
                            alias_node = ac
            if qn_node is None:
                continue
            target = _decode(_txt(qn_node))
            alias = _decode(_txt(alias_node)) if alias_node else None
            self._add_ref(kind=ReferenceKind.IMPORT, target_name=target, node=node, args_summary=alias)

    # ---------------------------------------------------------------- Python

    def _walk_python(self, node: Node) -> None:
        t = node.type
        cfg = q.PYTHON

        if t in cfg.class_like:
            name_node = _field(node, "name")
            name = _decode(_txt(name_node)) if name_node else "?"
            sym = self._new_symbol(kind=SymbolKind.CLASS, name=name, node=node, parent_id=self._cur.symbol_id)
            sc = _field(node, "superclasses")
            if sc is not None:
                for c in sc.named_children:
                    self._add_ref(kind=ReferenceKind.EXTENDS, target_name=_decode(_txt(c)), node=sc)
            self.scopes.append(_Scope("class", sym.id, sym.qualified_name, "."))
            body = _field(node, "body")
            for c in (body.children if body else []):
                self._walk_python(c)
            self.scopes.pop()
            return

        if t in cfg.function_like:
            name_node = _field(node, "name")
            name = _decode(_txt(name_node)) if name_node else "?"
            kind = SymbolKind.METHOD if self._cur.kind == "class" else SymbolKind.FUNCTION
            params = _field(node, "parameters")
            sym = self._new_symbol(kind=kind, name=name, node=node, parent_id=self._cur.symbol_id,
                                    signature=_decode(_txt(params)) if params else None)
            self.scopes.append(_Scope("method" if kind == SymbolKind.METHOD else "function", sym.id,
                                       sym.qualified_name, "."))
            body = _field(node, "body")
            for c in (body.children if body else []):
                self._walk_python(c)
            self.scopes.pop()
            return

        if t in cfg.import_like:
            self._py_import(node)
            return

        if t in cfg.call_like:
            args = _args_node(node)
            # First named child, not child_by_field_name("function"): the field lookup returns a dangling
            # node on some error-recovered TypeScript trees and segfaults (seen on a large real-world app).
            fn = next((c for c in node.children if c.is_named and c.type not in ("arguments", "type_arguments")), None)
            callee = _decode(_txt(fn)) if fn else _decode(_txt(node))
            args_text = _decode(_txt(args)) if args else ""
            self._add_ref(kind=ReferenceKind.CALL, target_name=callee, node=node, args_summary=args_text)
            self._match_call(callee, args_text, node)
            if fn is not None:
                self._walk_python(fn)
            if args:
                for c in args.children:
                    self._walk_python(c)
            return

        for c in node.children:
            self._walk_python(c)

    def _py_import(self, node: Node) -> None:
        if node.type == "import_statement":
            for c in node.named_children:
                target = _decode(_txt(c))
                self._add_ref(kind=ReferenceKind.IMPORT, target_name=target, node=node)
        else:  # import_from_statement
            module_node = _field(node, "module_name")
            module = _decode(_txt(module_node)) if module_node else "?"
            for c in node.named_children:
                if c is module_node or c.type in ("dotted_name",) and c is module_node:
                    continue
                if c.type in ("dotted_name", "identifier", "aliased_import", "wildcard_import"):
                    if c is module_node:
                        continue
                    name = _decode(_txt(c))
                    self._add_ref(kind=ReferenceKind.IMPORT, target_name=f"{module}.{name}", node=node,
                                  args_summary=name)

    # ---------------------------------------------------------------- JS / TS / JSX / TSX

    def _walk_js(self, node: Node) -> None:
        t = node.type
        cfg = q.JS

        if t in cfg.class_like:
            name_node = _field(node, "name")
            name = _decode(_txt(name_node)) if name_node else "?"
            sym = self._new_symbol(kind=SymbolKind.CLASS, name=name, node=node, parent_id=self._cur.symbol_id)
            for c in node.children:
                if c.type in cfg.extends_containers:
                    txt = _decode(_txt(c))
                    parent = txt.replace("extends", "", 1).strip()
                    if parent:
                        self._add_ref(kind=ReferenceKind.EXTENDS, target_name=parent, node=c)
            self.scopes.append(_Scope("class", sym.id, sym.qualified_name, "."))
            body = _field(node, "body")
            for c in (body.children if body else []):
                self._walk_js(c)
            self.scopes.pop()
            return

        if t in cfg.method_like:
            name_node = _field(node, "name")
            name = _decode(_txt(name_node)) if name_node else "?"
            params = _field(node, "parameters")
            sym = self._new_symbol(kind=SymbolKind.METHOD, name=name, node=node, parent_id=self._cur.symbol_id,
                                    signature=_decode(_txt(params)) if params else None)
            self.scopes.append(_Scope("method", sym.id, sym.qualified_name, "."))
            body = _field(node, "body")
            for c in (body.children if body else []):
                self._walk_js(c)
            self.scopes.pop()
            return

        if t == "function_declaration":
            name_node = _field(node, "name")
            name = _decode(_txt(name_node)) if name_node else "?"
            kind = SymbolKind.COMPONENT if name[:1].isupper() else SymbolKind.FUNCTION
            params = _field(node, "parameters")
            sym = self._new_symbol(kind=kind, name=name, node=node, parent_id=self._cur.symbol_id,
                                    signature=_decode(_txt(params)) if params else None)
            self.scopes.append(_Scope("function", sym.id, sym.qualified_name, "."))
            body = _field(node, "body")
            for c in (body.children if body else []):
                self._walk_js(c)
            self.scopes.pop()
            return

        if t == "variable_declarator":
            name_node = _field(node, "name")
            value_node = _field(node, "value")
            if name_node is not None and value_node is not None and value_node.type in (
                "arrow_function", "function_expression",
            ):
                name = _decode(_txt(name_node))
                kind = SymbolKind.COMPONENT if name[:1].isupper() else SymbolKind.FUNCTION
                params = _field(value_node, "parameters") or _field(value_node, "parameter")
                sym = self._new_symbol(kind=kind, name=name, node=node, parent_id=self._cur.symbol_id,
                                        signature=_decode(_txt(params)) if params else None)
                self.scopes.append(_Scope("function", sym.id, sym.qualified_name, "."))
                body = _field(value_node, "body")
                if body is not None:
                    for c in body.children:
                        self._walk_js(c)
                else:
                    self._walk_js(value_node)
                self.scopes.pop()
                return
            for c in node.children:
                self._walk_js(c)
            return

        if t == "import_statement":
            src = _field(node, "source")
            module = _string_value(src) if src is not None else _decode(_txt(node))
            self._add_ref(kind=ReferenceKind.IMPORT, target_name=module or "?", node=node)
            return

        if t in cfg.new_like:
            args = _args_node(node)
            ctor = _field(node, "constructor")
            name = _decode(_txt(ctor)) if ctor else _decode(_txt(node))
            self._add_ref(kind=ReferenceKind.NEW, target_name=name, node=node,
                          args_summary=_decode(_txt(args)) if args else None)
            if args:
                for c in args.children:
                    self._walk_js(c)
            return

        if t in cfg.call_like:
            args = _args_node(node)
            # First named child, not child_by_field_name("function"): the field lookup returns a dangling
            # node on some error-recovered TypeScript trees and segfaults (seen on a large real-world app).
            fn = next((c for c in node.children if c.is_named and c.type not in ("arguments", "type_arguments")), None)
            callee = _decode(_txt(fn)) if fn else _decode(_txt(node))
            args_text = _decode(_txt(args)) if args else ""
            self._add_ref(kind=ReferenceKind.CALL, target_name=callee, node=node, args_summary=args_text)
            self._match_call(callee, args_text, node)
            if fn is not None and fn.type != "identifier":
                self._walk_js(fn)
            if args:
                for c in args.children:
                    self._walk_js(c)
            return

        if t in cfg.jsx_attribute:
            name_node = node.named_children[0] if node.named_children else None
            attr_name = _decode(_txt(name_node)) if name_node else ""
            if attr_name in JSX_ATTR_RULES:
                sub_kind, conf = JSX_ATTR_RULES[attr_name]
                self._add_taint(role="sink", sub_kind=sub_kind, node=node, pattern_id=f"jsx.{attr_name}",
                                 confidence=conf)
            for c in node.children:
                self._walk_js(c)
            return

        if t in cfg.member_access:
            is_call_target = node.parent is not None and node.parent.type == "call_expression" and \
                _field(node.parent, "function") is node
            if not is_call_target:
                text = _decode(_txt(node))
                for rule in JS_PROPERTY_RULES:
                    if rule.name_re.search(text):
                        self._add_taint(role=rule.role, sub_kind=rule.sub_kind, node=node,
                                        pattern_id=rule.pattern_id, confidence=rule.confidence)
                        break
            for c in node.children:
                self._walk_js(c)
            return

        for c in node.children:
            self._walk_js(c)


def _error_ratio(root: Node) -> tuple[int, int]:
    """(error_bytes, total_bytes): byte-span of ERROR/MISSING nodes vs. the whole file. A single ERROR
    node commonly swallows a large unparseable span as one node, so counting *nodes* (as opposed to
    bytes) badly undercounts how much of the file failed to parse; don't recurse into an ERROR node's
    children since its span already accounts for them."""
    total = max(root.end_byte - root.start_byte, 1)
    errors = 0
    stack = [root]
    while stack:
        n = stack.pop()
        if n.is_error or n.is_missing:
            errors += n.end_byte - n.start_byte
            continue
        stack.extend(n.children)
    return errors, total


class TreeSitterAdapter:
    """EngineAdapter for the baseline tree-sitter indexer."""

    name = "treesitter"
    role: EngineRole = "indexer"
    languages: ClassVar[set[Language]] = {
        Language.PHP, Language.PYTHON, Language.JAVASCRIPT, Language.TYPESCRIPT, Language.JSX, Language.TSX,
    }
    stacks: set[Stack] | None = None

    def available(self) -> tuple[bool, str]:
        try:
            import tree_sitter
            import tree_sitter_language_pack  # noqa: F401
        except ImportError as exc:
            return False, str(exc)
        return True, getattr(tree_sitter, "__version__", "0")

    async def run(self, ctx: EngineContext) -> EngineResult:
        ok, reason = self.available()
        if not ok:
            return EngineResult(run=failed_run(self.name, None, len(ctx.files), reason))

        started = started_run(self.name, None, len(ctx.files), version=reason)
        symbols: list[Symbol] = []
        references: list[Reference] = []
        taint_nodes: list[TaintNode] = []
        coverage: list[CoverageEntry] = []

        for entry in ctx.files:
            try:
                self._index_file(ctx, entry, symbols, references, taint_nodes, coverage)
            except Exception as exc:  # noqa: BLE001 - an adapter must never raise past run()
                log.warning("treesitter.file_failed", path=entry.path, error=str(exc))
                coverage.append(CoverageEntry(
                    path=entry.path, language=entry.language, stack=entry.stack,
                    status=CoverageStatus.PARSE_FAILED, parser=self.name,
                    reason=f"{type(exc).__name__}: {exc}",
                ))

        run = finish_run(started, exit_code=0, findings=0)
        return EngineResult(
            run=run, symbols=symbols, references=references, taint_nodes=taint_nodes, coverage=coverage,
        )

    def _index_file(self, ctx: EngineContext, entry: AnalysisSetEntry, symbols: list[Symbol],
                     references: list[Reference], taint_nodes: list[TaintNode], coverage: list[CoverageEntry]) -> None:
        grammar = LANG_GRAMMAR.get(entry.language)
        if grammar is None:
            return
        abs_path = Path(ctx.target_root) / entry.path
        data = abs_path.read_bytes()
        parser = get_parser(grammar)
        tree = parser.parse(data)
        root = tree.root_node
        if root.has_error:
            errors, total = _error_ratio(root)
            if total and errors / total > 0.30:
                coverage.append(CoverageEntry(
                    path=entry.path, language=entry.language, stack=entry.stack,
                    status=CoverageStatus.PARSE_FAILED, parser=self.name,
                    reason=f"{errors}/{total} error bytes",
                ))
                return

        walker = _Walker(language=entry.language, file=entry.path, stack=entry.stack, src=data, parser_name=self.name)
        walker.walk(root)
        symbols.extend(walker.symbols)
        references.extend(walker.references)
        taint_nodes.extend(walker.taint_nodes)
