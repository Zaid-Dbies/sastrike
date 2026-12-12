"""Flask / Django / FastAPI route extraction over the per-file AST info collected by `ast_indexer.py`.

Flask and FastAPI share the same decorator shape (`@app.get(...)`, `@router.post(...)`, `@bp.route(...)`)
so one extractor handles both plus Flask's `add_url_rule`. Django uses a distinct `urlpatterns = [...]`
shape in `urls.py`, handled separately.
"""

from __future__ import annotations

import ast
from typing import TYPE_CHECKING, Any

from sastrike.contracts.codeindex import MiddlewareInfo, Route, TaintNode
from sastrike.contracts.finding import Confidence, Location
from sastrike.contracts.index import Stack
from sastrike.engine.python import patterns
from sastrike.engine.python.patterns import dotted, match_dotted
from sastrike.index import ids

if TYPE_CHECKING:
    from sastrike.engine.python.ast_indexer import FileInfo, FunctionRecord

HTTP_VERBS = {"get", "post", "put", "delete", "patch", "options", "head"}
AUTH_DECORATOR_CATEGORY = {"login_required": "auth", "permission_required": "authorization"}
NameIndex = dict[str, dict[str, Any]]


def build_name_index(file_infos: list[FileInfo]) -> NameIndex:
    """qualified_name -> Symbol (always) and simple name -> Symbol (only when unique across the run),
    used for best-effort cross-file handler binding (Django `urls.py` -> `views.py`)."""
    by_qualname: dict[str, Any] = {}
    by_simple_lists: dict[str, list[Any]] = {}
    for fi in file_infos:
        for fn in fi.functions:
            by_qualname[fn.symbol.qualified_name] = fn.symbol
            by_simple_lists.setdefault(fn.symbol.name, []).append(fn.symbol)
        for c in fi.classes:
            by_qualname[c.symbol.qualified_name] = c.symbol
            by_simple_lists.setdefault(c.symbol.name, []).append(c.symbol)
    by_simple = {name: syms[0] for name, syms in by_simple_lists.items() if len(syms) == 1}
    return {"by_qualname": by_qualname, "by_simple": by_simple}


def extract_routes(fi: FileInfo, name_index: NameIndex) -> tuple[list[Route], list[MiddlewareInfo], list[TaintNode]]:
    routes, mw, taint = _extract_decorator_and_call_routes(fi, name_index)
    d_routes, d_mw, d_taint = _extract_django_routes(fi, name_index)
    return routes + d_routes, mw + d_mw, taint + d_taint


# ---------------------------------------------------------------------------------- Flask / FastAPI
def _router_prefixes(fi: FileInfo) -> dict[str, str]:
    prefixes: dict[str, str] = {}
    for assign in fi.module_assigns:
        if not isinstance(assign.value, ast.Call) or len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name):
            continue
        ctor = dotted(assign.value.func)
        if not ctor or ctor.rsplit(".", 1)[-1] not in ("APIRouter", "Blueprint"):
            continue
        prefix = ""
        for kw in assign.value.keywords:
            if kw.arg in ("prefix", "url_prefix") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                prefix = kw.value.value
        prefixes[assign.targets[0].id] = prefix
    return prefixes


def _decorator_methods(call: ast.Call, verb: str) -> list[str]:
    if verb != "route":
        return [verb.upper()]
    for kw in call.keywords:
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
            methods = [el.value for el in kw.value.elts if isinstance(el, ast.Constant) and isinstance(el.value, str)]
            if methods:
                return [m.upper() for m in methods]
    return ["GET"]


def _decorator_middleware(decorators: list[ast.expr], exclude: ast.expr) -> tuple[list[str], list[MiddlewareInfo]]:
    names: list[str] = []
    rows: list[MiddlewareInfo] = []
    for d in decorators:
        if d is exclude:
            continue
        dn = dotted(d)
        suffix = (dn or "").rsplit(".", 1)[-1]
        if suffix in patterns.GUARD_DECORATOR_SUFFIXES:
            names.append(suffix)
            rows.append(MiddlewareInfo(alias=suffix, symbol_id=None, category=AUTH_DECORATOR_CATEGORY.get(suffix, "authorization")))
        elif suffix == "csrf_exempt":
            names.append(suffix)
            rows.append(MiddlewareInfo(alias=suffix, symbol_id=None, category="csrf"))
    return names, rows


def _fastapi_dependencies(fn: FunctionRecord) -> tuple[list[str], list[MiddlewareInfo]]:
    """`param: X = Depends(auth_fn)` -> middleware entries; heuristic auth category by name."""
    names: list[str] = []
    rows: list[MiddlewareInfo] = []
    args = fn.node.args
    pos_args = list(args.posonlyargs) + list(args.args)
    pos_defaults = list(args.defaults)
    paired = list(zip(pos_args[len(pos_args) - len(pos_defaults):], pos_defaults)) if pos_defaults else []
    paired += [(a, d) for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None]
    for _arg, default in paired:
        if isinstance(default, ast.Call) and match_dotted(dotted(default.func), "Depends") and default.args:
            dep_name = dotted(default.args[0]) or "?"
            names.append(dep_name)
            is_auth = any(k in dep_name.lower() for k in ("auth", "login", "permission", "current_user"))
            rows.append(MiddlewareInfo(alias=dep_name, symbol_id=None, category="authorization" if is_auth else "other"))
    return names, rows


def _route_param_taint(fi: FileInfo, fn: FunctionRecord, pname: str, fallback_node: ast.AST) -> TaintNode:
    target: ast.AST = fallback_node
    for a in list(fn.node.args.posonlyargs) + list(fn.node.args.args) + list(fn.node.args.kwonlyargs):
        if a.arg == pname:
            target = a
            break
    col = getattr(target, "col_offset", None)
    return TaintNode(
        id=ids.node_id(fi.path, target.lineno, col, "source", "route_param"),
        role="source",
        sub_kind="route_param",
        location=Location(path=fi.path, start_line=target.lineno, end_line=getattr(target, "end_lineno", target.lineno)),
        symbol_id=fn.symbol.id,
        snippet=pname,
        pattern_id="python.route.path_param",
        engine="python-ast",
        confidence=Confidence.HIGH,
        attrs={"param": pname},
    )


def _extract_decorator_and_call_routes(fi: FileInfo, name_index: NameIndex) -> tuple[list[Route], list[MiddlewareInfo], list[TaintNode]]:
    routes: list[Route] = []
    middleware: list[MiddlewareInfo] = []
    taint: list[TaintNode] = []
    prefixes = _router_prefixes(fi)
    stack = fi.stack or Stack.PYTHON_GENERIC

    for fn in fi.functions:
        for d in fn.decorators:
            if not isinstance(d, ast.Call) or not isinstance(d.func, ast.Attribute):
                continue
            verb = d.func.attr
            if verb not in HTTP_VERBS and verb != "route":
                continue
            if not d.args or not (isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str)):
                continue
            owner = dotted(d.func.value)
            prefix = prefixes.get(owner or "", "")
            full_path = f"{prefix}{d.args[0].value}"
            methods = _decorator_methods(d, verb)
            mw_names, mw_rows = _decorator_middleware(fn.decorators, exclude=d)
            dep_names, dep_rows = _fastapi_dependencies(fn)
            mw_names += dep_names
            mw_rows += dep_rows
            params = patterns.route_param_names(full_path)
            auth_required = True if any(n in patterns.GUARD_DECORATOR_SUFFIXES for n in mw_names) or any(
                r.category == "authorization" for r in dep_rows
            ) else None
            rid = ids.route_id(stack, methods, full_path, fi.path, d.lineno)
            routes.append(
                Route(
                    id=rid,
                    stack=stack,
                    methods=methods,
                    path=full_path,
                    name=None,
                    handler_raw=fn.symbol.qualified_name,
                    handler_symbol_id=fn.symbol.id,
                    middleware=mw_names,
                    params=params,
                    route_model_bindings={},
                    location=Location(path=fi.path, start_line=d.lineno, end_line=getattr(d, "end_lineno", d.lineno)),
                    group_prefix=prefix or None,
                    auth_required=auth_required,
                )
            )
            middleware.extend(mw_rows)
            for pname in params:
                taint.append(_route_param_taint(fi, fn, pname, d))

    # Flask `add_url_rule('/path', 'endpoint', view_func, methods=[...])`
    for node in ast.walk(fi.tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_url_rule"):
            continue
        if not node.args or not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            continue
        path = node.args[0].value
        view_name = None
        if len(node.args) >= 3:
            view_name = dotted(node.args[2])
        else:
            vf_kw = next((k for k in node.keywords if k.arg == "view_func"), None)
            view_name = dotted(vf_kw.value) if vf_kw else None
        methods = ["GET"]
        m_kw = next((k for k in node.keywords if k.arg == "methods"), None)
        if m_kw and isinstance(m_kw.value, (ast.List, ast.Tuple)):
            lits = [el.value for el in m_kw.value.elts if isinstance(el, ast.Constant) and isinstance(el.value, str)]
            if lits:
                methods = [m.upper() for m in lits]
        handler_sym = None
        if view_name:
            handler_sym = name_index["by_qualname"].get(f"{fi.module_symbol.qualified_name}.{view_name}") or name_index["by_simple"].get(view_name)
        routes.append(
            Route(
                id=ids.route_id(stack, methods, path, fi.path, node.lineno),
                stack=stack,
                methods=methods,
                path=path,
                name=None,
                handler_raw=view_name or "?",
                handler_symbol_id=handler_sym.id if handler_sym else None,
                middleware=[],
                params=patterns.route_param_names(path),
                route_model_bindings={},
                location=Location(path=fi.path, start_line=node.lineno, end_line=getattr(node, "end_lineno", node.lineno)),
            )
        )
    return routes, middleware, taint


# ---------------------------------------------------------------------------------- Django
DJANGO_PATH_FUNCS = {"path", "re_path", "url"}


def _extract_django_routes(fi: FileInfo, name_index: NameIndex) -> tuple[list[Route], list[MiddlewareInfo], list[TaintNode]]:
    urlpatterns_assign = next(
        (
            a
            for a in fi.module_assigns
            if len(a.targets) == 1 and isinstance(a.targets[0], ast.Name) and a.targets[0].id == "urlpatterns"
        ),
        None,
    )
    if urlpatterns_assign is None or not isinstance(urlpatterns_assign.value, (ast.List, ast.Tuple)):
        return [], [], []

    stack = fi.stack or Stack.PYTHON_DJANGO
    routes: list[Route] = []
    for el in urlpatterns_assign.value.elts:
        if not isinstance(el, ast.Call):
            continue
        fn_name = dotted(el.func)
        if not fn_name or fn_name.rsplit(".", 1)[-1] not in DJANGO_PATH_FUNCS:
            continue
        if not el.args:
            continue
        path_arg = el.args[0]
        path_text = path_arg.value if isinstance(path_arg, ast.Constant) and isinstance(path_arg.value, str) else "?"
        view_arg = el.args[1] if len(el.args) > 1 else None
        name_kw = next((k for k in el.keywords if k.arg == "name"), None)
        route_name = name_kw.value.value if name_kw is not None and isinstance(name_kw.value, ast.Constant) else None

        handler_raw = "?"
        handler_symbol = None
        if view_arg is not None:
            if isinstance(view_arg, ast.Call) and isinstance(view_arg.func, ast.Attribute) and view_arg.func.attr == "as_view":
                cls_name = dotted(view_arg.func.value)
                handler_raw = f"{cls_name}.as_view()" if cls_name else "?.as_view()"
                handler_symbol = name_index["by_simple"].get((cls_name or "").split(".")[-1])
            elif isinstance(view_arg, ast.Call) and dotted(view_arg.func) == "include":
                handler_raw = "include(...)"
            else:
                handler_raw = dotted(view_arg) or "?"
                handler_symbol = name_index["by_simple"].get(handler_raw.split(".")[-1])

        routes.append(
            Route(
                id=ids.route_id(stack, ["ANY"], path_text, fi.path, el.lineno),
                stack=stack,
                methods=["ANY"],
                path=path_text,
                name=route_name,
                handler_raw=handler_raw,
                handler_symbol_id=handler_symbol.id if handler_symbol else None,
                middleware=[],
                params=patterns.route_param_names(path_text) if path_text != "?" else [],
                route_model_bindings={},
                location=Location(path=fi.path, start_line=el.lineno, end_line=getattr(el, "end_lineno", el.lineno)),
            )
        )
    return routes, [], []
