"""laravel adapter (indexer): Python-side Laravel semantics layered on top of what php_parser
already produced. It reads php_parser's OWN dump.jsonl again (ctx.out_dir sibling
`../php_parser/dump.jsonl`) rather than querying the index DB, so it can run as an independent
engine step. It finalizes Route.handler_symbol_id / route_model_bindings / auth_required and the
path and middleware that RouteServiceProvider (or, from Laravel 11, bootstrap/app.php) adds to a
whole route file, emits
VALIDATION FlowEdges from a handler to its FormRequest, and flags two deterministic risk patterns:
wide-open mass assignment and unauthenticated mutating admin/api routes (sign-in, sign-up and
password-reset routes aside: those are open by design).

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
from collections import defaultdict
from dataclasses import dataclass
from typing import ClassVar

from sastrike.contracts.codeindex import EdgeKind, FlowEdge, Reference, ReferenceKind
from sastrike.contracts.finding import Confidence, Engine, Finding, Severity, compute_fingerprints
from sastrike.contracts.index import Language, Stack
from sastrike.engine.base import EngineContext, EngineResult, finish_run, started_run
from sastrike.index import ids
from sastrike.logging import get_logger
from sastrike.safe_fs import read_out_dir

from ._dump_reader import RouteFileGroup, parse_dump_jsonl
from .php_parser import _primary_stack

log = get_logger(__name__)

_AUTH_MIDDLEWARE_RE = re.compile(r"^(auth|sanctum|verified|signed)(:.*)?$|^can:")
_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_GUARDED_PATH_PREFIXES = ("/admin", "/api")

_CONSTRUCTOR = "__construct"
_INVOKE = "__invoke"
# What a stock RouteServiceProvider's `$this->namespace` holds. Used only as the first guess when
# the provider passes that property instead of a literal string; a guess that names no indexed
# class is dropped.
_DEFAULT_CONTROLLER_NAMESPACE = "App\\Http\\Controllers"
_QUOTED_RE = re.compile(r"""(['"])((?:(?!\1).)+)\1""")
_ROUTE_FILE_RE = re.compile(r"""base_path\(\s*['"]([^'"]+\.php)['"]\s*\)""")
_CLOSURE_ARG_RE = re.compile(r"^(static\s+)?(function\b|fn\b)")
# Where a Laravel app keeps its providers, relative to the app's root (what base_path() returns).
_PROVIDERS_DIR = "app/Providers/"
# Where a Laravel 11+ app names its route files, relative to the app's root.
_BOOTSTRAP_FILE = "bootstrap/app.php"
_PATH_PARAM_RE = re.compile(r"\{(\w+)\??\}")
# Routes that are open by design (see _is_sign_in_route), named without '-' and '_', in lower case.
_SIGN_IN_NAMES = frozenset({
    "login", "signin", "register", "signup", "authenticate",
    "forgotpassword", "resetpassword", "sendresetlinkemail", "sendpasswordresetlink",
})
_SIGN_IN_PATH_ENDINGS = (("password", "email"), ("password", "reset"))
# The options array of `$this->middleware('auth', ['only' => [...], 'except' => 'x'])`. A value counts
# only when it is a string or a list of strings and nothing else.
_STRING = r"""(?:'[^']*'|"[^"]*")"""
_STRING_LIST = rf"(?:\[\s*(?:{_STRING}\s*,?\s*)*\]|array\s*\(\s*(?:{_STRING}\s*,?\s*)*\))"
_METHOD_OPTION_RE = re.compile(rf"""(['"])(only|except)\1\s*=>\s*({_STRING_LIST}|{_STRING})""")
# What is left of an options array once its only/except entries are taken out, if it held nothing else.
_EMPTY_ARRAY_RE = re.compile(r"^(?:\[[\s,]*\]|array\s*\([\s,]*\))$")


@dataclass(frozen=True)
class _ProviderGroup:
    """What the app wraps one whole route file in: RouteServiceProvider's
    `Route::middleware('web')->namespace($this->namespace)->group(base_path('routes/web.php'))`, or
    bootstrap/app.php's `->withRouting(web: ..., api: ...)` from Laravel 11."""

    namespace: str | None = None  # the literal string passed to ->namespace(), if it was one
    namespace_is_dynamic: bool = False  # ->namespace() was called with something else
    middleware: tuple[str, ...] = ()
    prefix: str = ""  # URL prefix from ->prefix('api'), without surrounding slashes


@dataclass(frozen=True)
class _ConstructorMiddleware:
    """One `$this->middleware(...)` call in a controller constructor, with its ->only()/->except()."""

    names: tuple[str, ...]
    only: frozenset[str] | None = None
    except_: frozenset[str] | None = None

    def applies_to(self, method: str) -> bool:
        if self.only is not None and method not in self.only:
            return False
        return self.except_ is None or method not in self.except_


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
        # A file named in withRouting() takes what Laravel itself applies there, over any chain.
        provider_groups = {
            **_provider_groups(parsed.references),
            **_bootstrap_groups(parsed.route_file_groups),
        }
        id_to_qn = {symbol_id: qn for qn, symbol_id in by_qn.items()}
        constructor_middleware = _constructor_middleware(parsed.references, id_to_qn, parsed.more_arguments)
        parent_constructor_callers = _parent_constructor_callers(parsed.references, id_to_qn)
        model_short = {
            qn.rsplit("\\", 1)[-1]: qn for (_f, qn), meta in parsed.symbol_meta.items() if meta["kind"] == "model"
        }

        routes = []
        edges: list[FlowEdge] = []
        findings: list[Finding] = []

        for route in parsed.routes:
            provider_group = _provider_group_for(route.location.path, provider_groups)
            written_class, method = _split_handler(route.handler_raw)
            handler_qn = None
            if written_class:
                handler_qn = _bind_handler(
                    written_class,
                    method or _INVOKE,
                    candidates=_class_candidates(
                        written_class,
                        imports=use_map.get(route.location.path, {}),
                        group_namespace=parsed.route_namespace.get(route.id),
                        provider_group=provider_group,
                    ),
                    by_qn=by_qn,
                )
            handler_symbol_id = by_qn.get(handler_qn) if handler_qn else None
            handler_meta = by_qn_meta.get(handler_qn) if handler_qn else None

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

            # Effective middleware, outermost first: what the provider wraps the file in, what the
            # route file declares, then what the controller's constructor registers for this method.
            controller_middleware: list[str] = []
            if handler_qn:
                class_qn, handler_method = handler_qn.rsplit("::", 1)
                controller_middleware = _middleware_from_constructors(
                    class_qn, handler_method, constructor_middleware, parent_constructor_callers, by_qn, by_qn_meta
                )
            middleware = list(dict.fromkeys([*provider_group.middleware, *route.middleware, *controller_middleware]))
            auth_required = any(_AUTH_MIDDLEWARE_RE.match(m) for m in middleware)

            # The route keeps the id php-parser gave it, so this copy replaces that row in the index.
            path = _prefixed_path(provider_group.prefix, route.path)
            group_prefix = "/".join(p for p in (provider_group.prefix, (route.group_prefix or "").strip("/")) if p)
            params = list(dict.fromkeys([*_PATH_PARAM_RE.findall(provider_group.prefix), *route.params]))

            routes.append(
                route.model_copy(
                    update={
                        "path": path,
                        "group_prefix": group_prefix or None,
                        "params": params,
                        "handler_symbol_id": handler_symbol_id,
                        "middleware": middleware,
                        "route_model_bindings": route_model_bindings,
                        "auth_required": auth_required,
                    }
                )
            )

            if (
                not auth_required
                and any(path.startswith(p) for p in _GUARDED_PATH_PREFIXES)
                and any(m in _MUTATING_METHODS for m in route.methods)
            ):
                if _is_sign_in_route(path, route.handler_raw):
                    log.info("laravel.unauth_route.sign_in_route_skipped", path=path, handler=route.handler_raw)
                else:
                    findings.append(_unauth_route_finding(routes[-1], ctx.run_id))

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


def _build_use_map(references: list[Reference]) -> dict[str, dict[str, str]]:
    use_map: dict[str, dict[str, str]] = {}
    for ref in references:
        if ref.kind != ReferenceKind.IMPORT:
            continue
        file_path = ref.location.path
        fqcn = ref.target_name.lstrip("\\")
        short = fqcn.rsplit("\\", 1)[-1]
        use_map.setdefault(file_path, {})[short] = fqcn
    return use_map


def _split_handler(handler_raw: str) -> tuple[str | None, str | None]:
    """(class as written, method) from Route.handler_raw. The method is None for a bare class
    string ('FileUploader'), which Laravel dispatches to __invoke."""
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
    return cls, method


def _plain(name: str) -> str:
    return name.replace("-", "").replace("_", "").lower()


def _is_sign_in_route(path: str, handler_raw: str) -> bool:
    """Whether a route is where a visitor signs in, signs up or asks for a password reset: open by
    design, so not worth a "no auth middleware" finding. Told by the last part of the path
    ('/api/login', '/password/email') or by the handler's method ('AuthController@register'); the
    name has to match whole, so '/login-as/{user}' and '/login/settings' are not taken for one."""
    parts = [_plain(part) for part in path.split("/") if part and not part.startswith("{")]
    if parts and parts[-1] in _SIGN_IN_NAMES:
        return True
    if tuple(parts[-2:]) in _SIGN_IN_PATH_ENDINGS:
        return True
    _class, method = _split_handler(handler_raw)
    return method is not None and _plain(method) in _SIGN_IN_NAMES


def _join_namespace(*parts: str | None) -> str:
    return "\\".join(p.strip("\\") for p in parts if p and p.strip("\\"))


def _class_candidates(
    written_class: str,
    *,
    imports: dict[str, str],
    group_namespace: str | None,
    provider_group: _ProviderGroup,
) -> list[str]:
    """Fully qualified names the class a route names could have, most specific first."""
    if written_class.startswith("\\"):
        return [written_class.lstrip("\\")]
    candidates: list[str] = []
    if written_class in imports:
        candidates.append(imports[written_class])
    if provider_group.namespace:
        candidates.append(_join_namespace(provider_group.namespace, group_namespace, written_class))
    elif provider_group.namespace_is_dynamic:
        candidates.append(_join_namespace(_DEFAULT_CONTROLLER_NAMESPACE, group_namespace, written_class))
    candidates.append(_join_namespace(group_namespace, written_class))
    return list(dict.fromkeys(candidates))


def _bind_handler(
    written_class: str, method: str, *, candidates: list[str], by_qn: dict[str, str]
) -> str | None:
    """Qualified name of the indexed method a route dispatches to, or None. Tries each candidate
    class, then falls back to the one indexed method whose class name ends with the class as the
    route (and its groups) wrote it. Two classes that both fit are never guessed between."""
    for class_qn in candidates:
        qn = f"{class_qn}::{method}"
        if qn in by_qn:
            return qn
    relative = candidates[-1] if candidates else written_class.lstrip("\\")
    suffix = f"\\{relative}::{method}"
    matches = [qn for qn in by_qn if qn.endswith(suffix)]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        log.info("laravel.handler.ambiguous", handler=f"{written_class}@{method}", candidates=len(matches))
    return None


def _call_name(target_name: str) -> str:
    return target_name.rsplit("->", 1)[-1].rsplit("::", 1)[-1]


def _quoted_strings(text: str | None) -> list[str]:
    """String literals in a PHP argument summary, with `\\\\` read as one backslash."""
    return [m.group(2).replace("\\\\", "\\") for m in _QUOTED_RE.finditer(text or "")]


def _chains(references: list[Reference]) -> dict[tuple[str, str | None, int], list[Reference]]:
    """Calls grouped by fluent chain: php-parser records every call of one chain at the line the
    chain starts on, inside the same enclosing symbol."""
    chains: dict[tuple[str, str | None, int], list[Reference]] = defaultdict(list)
    for ref in references:
        if ref.kind in (ReferenceKind.CALL, ReferenceKind.STATIC_ACCESS):
            chains[(ref.location.path, ref.from_symbol_id, ref.location.start_line)].append(ref)
    return chains


def _provider_groups(references: list[Reference]) -> dict[str, _ProviderGroup]:
    """route file -> the namespace and middleware a `...->group(base_path('routes/x.php'))` chain
    applies to it. Covers the fluent form Laravel 5.4-10 ships in RouteServiceProvider and the same
    chain inside bootstrap/app.php's `then:`/`using:` closure. The route file is keyed by its path
    in the target, so an app in a subdirectory keeps its own groups."""
    groups: dict[str, _ProviderGroup] = {}
    for (provider_file, _from, _line), chain in _chains(references).items():
        app_root = _app_root(provider_file)
        route_file = None
        for ref in chain:
            match = _ROUTE_FILE_RE.search(ref.args_summary or "") if _call_name(ref.target_name) == "group" else None
            if match:
                route_file = match.group(1).lstrip("/")
        if route_file is None:
            continue
        namespace: str | None = None
        namespace_is_dynamic = False
        middleware: list[str] = []
        prefix_segments: list[str] = []
        for ref in chain:
            call = _call_name(ref.target_name)
            if call == "namespace":
                literals = _quoted_strings(ref.args_summary)
                if len(literals) == 1 and (ref.args_summary or "").strip()[:1] in ("'", '"'):
                    namespace = literals[0].strip("\\")
                else:
                    namespace_is_dynamic = True
            elif call == "middleware":
                middleware.extend(_quoted_strings(ref.args_summary))
            elif call == "prefix":
                prefix_segments.extend(seg.strip("/") for seg in _quoted_strings(ref.args_summary))
        groups[app_root + route_file] = _ProviderGroup(
            namespace=namespace,
            namespace_is_dynamic=namespace_is_dynamic,
            middleware=tuple(middleware),
            prefix="/".join(seg for seg in prefix_segments if seg),
        )
    return groups


def _app_root(registering_file: str) -> str:
    """The root of the app a file registers routes for, as a path prefix in the target ('' or
    ending in '/'): what base_path() points at."""
    if _PROVIDERS_DIR in registering_file:
        return registering_file.split(_PROVIDERS_DIR, 1)[0]
    if registering_file.endswith(_BOOTSTRAP_FILE):
        return registering_file[: -len(_BOOTSTRAP_FILE)]
    return ""


def _bootstrap_groups(route_file_groups: list[RouteFileGroup]) -> dict[str, _ProviderGroup]:
    """route file -> the middleware group and URL prefix bootstrap/app.php's withRouting() applies
    to it. A prefix that was not a literal string is unknown, so the path is left as written."""
    return {
        group.route_file: _ProviderGroup(middleware=group.middleware, prefix=group.prefix or "")
        for group in route_file_groups
    }


def _prefixed_path(prefix: str, path: str) -> str:
    """The URL a route answers on once the provider's prefix is applied to the route file's path."""
    joined = "/".join(part for part in (prefix.strip("/"), path.strip("/")) if part)
    return f"/{joined}"


def _provider_group_for(route_file: str, groups: dict[str, _ProviderGroup]) -> _ProviderGroup:
    return groups.get(route_file, _ProviderGroup())


def _method_options(options: str) -> tuple[frozenset[str] | None, frozenset[str] | None] | None:
    """(only, except) from the options array of `$this->middleware('auth', [...])`, the older way
    to name the methods a middleware covers. None when the array holds anything that cannot be read
    as exactly that: a variable, another option, or text the parser cut short."""
    found: dict[str, frozenset[str]] = {}

    def take(match: re.Match[str]) -> str:
        found[match.group(2)] = frozenset(_quoted_strings(match.group(3)))
        return ""

    if not _EMPTY_ARRAY_RE.match(_METHOD_OPTION_RE.sub(take, options.strip())):
        return None
    return found.get("only"), found.get("except")


def _constructor_middleware(
    references: list[Reference], id_to_qn: dict[str, str], more_arguments: dict[str, str]
) -> dict[str, list[_ConstructorMiddleware]]:
    """controller class -> the `$this->middleware(...)` calls in its own constructor. A call whose
    arguments, options array or ->only()/->except() cannot be read as string literals is left out:
    no fact is better than a wrong one. `more_arguments` is reference id -> the text of a call's
    arguments after the first, which is where the options array is."""
    out: dict[str, list[_ConstructorMiddleware]] = defaultdict(list)
    for (_file, from_symbol_id, _line), chain in _chains(references).items():
        from_qn = id_to_qn.get(from_symbol_id or "", "")
        if not from_qn.endswith(f"::{_CONSTRUCTOR}"):
            continue
        class_qn = from_qn.rsplit("::", 1)[0]
        registrations = [r for r in chain if r.target_name == f"{class_qn}->middleware"]
        if len(registrations) != 1:
            if registrations:
                log.info("laravel.constructor_middleware.skipped", controller=class_qn, reason="several on one line")
            continue
        args = (registrations[0].args_summary or "").strip()
        names = [] if _CLOSURE_ARG_RE.match(args) else _quoted_strings(args)
        only: frozenset[str] | None = None
        except_: frozenset[str] | None = None
        readable = bool(names)
        options = more_arguments.get(registrations[0].id)
        if options is not None:
            methods_named = _method_options(options)
            if methods_named is None:
                readable = False
            else:
                only, except_ = methods_named
        for ref in chain:
            if ref.target_name not in ("(chain)->only", "(chain)->except"):
                continue
            methods = frozenset(_quoted_strings(ref.args_summary))
            if not methods:
                readable = False
            elif ref.target_name.endswith("only"):
                only = methods
            else:
                except_ = methods
        if readable:
            out[class_qn].append(_ConstructorMiddleware(names=tuple(names), only=only, except_=except_))
        else:
            log.info("laravel.constructor_middleware.skipped", controller=class_qn, reason="not literal")
    return out


def _parent_constructor_callers(references: list[Reference], id_to_qn: dict[str, str]) -> set[str]:
    """Classes whose own constructor calls parent::__construct()."""
    callers: set[str] = set()
    for ref in references:
        if ref.kind == ReferenceKind.STATIC_ACCESS and ref.target_name == f"parent::{_CONSTRUCTOR}":
            from_qn = id_to_qn.get(ref.from_symbol_id or "", "")
            if from_qn.endswith(f"::{_CONSTRUCTOR}"):
                callers.add(from_qn.rsplit("::", 1)[0])
    return callers


def _middleware_from_constructors(
    class_qn: str,
    method: str,
    constructor_middleware: dict[str, list[_ConstructorMiddleware]],
    parent_constructor_callers: set[str],
    by_qn: dict[str, str],
    by_qn_meta: dict[str, dict],
) -> list[str]:
    """Middleware that constructors register for `method`, parent classes first. A parent's
    constructor counts only if it actually runs: the child has none of its own, or calls it."""
    lineage: list[str] = []
    current: str | None = class_qn
    while current and current not in lineage:
        lineage.append(current)
        has_own_constructor = f"{current}::{_CONSTRUCTOR}" in by_qn
        if has_own_constructor and current not in parent_constructor_callers:
            break
        parent = (by_qn_meta.get(current, {}).get("attrs") or {}).get("extends")
        current = parent.lstrip("\\") if isinstance(parent, str) else None
    names: list[str] = []
    for ancestor in reversed(lineage):
        for registration in constructor_middleware.get(ancestor, []):
            if registration.applies_to(method):
                names.extend(registration.names)
    return names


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
