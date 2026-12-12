"""CODE INDEX contract.

The index is what the AI reasons over, what the Auditor queries ("does this source reach this
sink, through what?"), what the swarm partitions by (whole FEATURE SLICES, never folders), and
what the coverage report is computed from. Stored in SQLite (index/db.py) with exactly these shapes.

Identity rules:
- ids are deterministic strings so re-indexing is idempotent: symbol id = sha1(stack|file|kind|qualname|
  start_line), node id = sha1(file|line|col|kind|sub_kind), route id = sha1(stack|methods|path|file|line).
- every location is a contracts.finding.Location (relative POSIX path, 1-based lines).
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from .finding import Confidence, Engine, Location
from .index import Language, Stack


# ---------------------------------------------------------------- symbols & references
class SymbolKind(StrEnum):
    NAMESPACE = "namespace"
    MODULE = "module"
    CLASS = "class"
    INTERFACE = "interface"
    TRAIT = "trait"
    FUNCTION = "function"
    METHOD = "method"
    PROPERTY = "property"
    CONSTANT = "constant"
    VARIABLE = "variable"
    COMPONENT = "component"  # React component
    VIEW = "view"  # Blade template / Jinja / Django template
    MODEL = "model"  # Eloquent / Django / Sequelize model
    CONTROLLER = "controller"
    FORM_REQUEST = "form_request"  # Laravel FormRequest / DRF serializer / validation schema
    MIDDLEWARE = "middleware"
    JOB = "job"
    LISTENER = "listener"
    COMMAND = "command"
    POLICY = "policy"
    GATE = "gate"


class Symbol(BaseModel):
    id: str
    stack: Stack | None
    language: Language
    kind: SymbolKind
    name: str
    qualified_name: str = Field(description="Namespace/class-qualified, e.g. App\\Http\\Controllers\\UserController::show")
    location: Location
    parent_id: str | None = Field(default=None, description="Enclosing class/module symbol")
    signature: str | None = Field(default=None, description="Parameter list as written, if any")
    modifiers: list[str] = Field(default_factory=list, description="public/static/async/exported/abstract …")
    attrs: dict[str, Any] = Field(
        default_factory=dict,
        description="Kind-specific facts: Model→{fillable,guarded,casts,relations,table}; FormRequest→{rules}; "
        "View→{escaped_echos,raw_echos,includes}; Middleware→{alias}; Component→{props}",
    )
    parser: str = Field(description="tree-sitter | php-parser | python-ast | ts-api")


class ReferenceKind(StrEnum):
    CALL = "call"
    NEW = "new"
    IMPORT = "import"
    EXTENDS = "extends"
    IMPLEMENTS = "implements"
    USES_TRAIT = "uses_trait"
    RENDERS_VIEW = "renders_view"  # view('x'), render_template, res.render
    DISPATCHES = "dispatches"  # jobs/events
    STATIC_ACCESS = "static_access"  # Facade::method
    PROPERTY_ACCESS = "property_access"


class Reference(BaseModel):
    id: str
    kind: ReferenceKind
    from_symbol_id: str | None = Field(description="Enclosing symbol where the reference occurs")
    target_name: str = Field(description="As written / best-effort qualified, e.g. 'DB::select', 'view', 'App\\Models\\User'")
    target_symbol_id: str | None = Field(default=None, description="Resolved symbol if the resolver could bind it")
    location: Location
    args_summary: str | None = Field(default=None, max_length=500, description="Argument text, truncated")


# ---------------------------------------------------------------- web surface
class Route(BaseModel):
    id: str
    stack: Stack
    methods: list[str] = Field(description="GET/POST/… or ['ANY']")
    path: str
    name: str | None = None
    handler_raw: str = Field(description="As written: 'UserController@show', [UserController::class,'show'], closure, view name")
    handler_symbol_id: str | None = None
    middleware: list[str] = Field(default_factory=list, description="Effective middleware incl. group/prefix inheritance")
    params: list[str] = Field(default_factory=list, description="Route parameters, e.g. ['user','id']")
    route_model_bindings: dict[str, str] = Field(default_factory=dict, description="param → model qualified name")
    location: Location
    group_prefix: str | None = None
    domain: str | None = None
    auth_required: bool | None = Field(default=None, description="Derived from middleware (auth/auth:sanctum/…); None if unknown")


class MiddlewareInfo(BaseModel):
    alias: str
    symbol_id: str | None
    category: str = Field(description="auth | csrf | throttle | cors | input-sanitizer | authorization | other")
    global_: bool = Field(default=False, alias="global")

    model_config = {"populate_by_name": True}


# ---------------------------------------------------------------- taint vocabulary
class SourceKind(StrEnum):
    REQUEST_INPUT = "request_input"  # body/query/all()
    ROUTE_PARAM = "route_param"
    HEADER = "header"
    COOKIE = "cookie"
    FILE_UPLOAD = "file_upload"
    URL = "url"  # full URL / referer / path
    ENV = "env"  # low-trust config
    DB_READ = "db_read"  # second-order (stored) — data that came from the DB
    EXTERNAL_RESPONSE = "external_response"  # HTTP client / webhook payloads
    CLI_ARG = "cli_arg"
    DESERIALIZED = "deserialized"
    DOM = "dom"  # location.hash, document.URL, postMessage


class SinkKind(StrEnum):
    SQL = "sql"
    NOSQL = "nosql"
    RAW_HTML = "raw_html"  # {!! !!}, |safe, dangerouslySetInnerHTML, innerHTML
    ESCAPED_HTML = "escaped_html"  # {{ }} — recorded so the Auditor can rule OUT XSS
    SHELL = "shell"
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    FILE_INCLUDE = "file_include"  # include/require/import()
    PATH = "path"  # path traversal target
    REDIRECT = "redirect"
    SSRF = "ssrf"  # outbound HTTP with attacker-influenced URL
    DESERIALIZE = "deserialize"
    EVAL = "eval"
    TEMPLATE = "template"  # template injection (render_template_string, Blade::render)
    MASS_ASSIGNMENT = "mass_assignment"  # Model::create($request->all())
    LDAP = "ldap"
    XPATH = "xpath"
    LOG = "log"
    HEADER_SET = "header_set"  # response header / cookie set from input
    CRYPTO = "crypto"
    AUTHZ_CHECK = "authz_check"  # Gate::allows / policy — not a sink, a *guard*; kept here for flow reasoning
    REGEX = "regex"


class TaintNode(BaseModel):
    """A SOURCE or SINK occurrence. Detected by pattern (engine) or by an analyzer; the flow layer joins them."""

    id: str
    role: str = Field(pattern=r"^(source|sink|sanitizer|guard)$")
    sub_kind: str = Field(description="SourceKind | SinkKind | sanitizer name (e.g. 'e()', 'intval', 'escapeshellarg')")
    location: Location
    symbol_id: str | None = Field(description="Enclosing function/method")
    snippet: str = Field(max_length=1000)
    pattern_id: str = Field(description="Which detector matched, e.g. 'laravel.request.input'")
    engine: Engine | str = Field(description="Producer: tsapi/php-parser/python-ast/opengrep/psalm/…")
    confidence: Confidence
    attrs: dict[str, Any] = Field(default_factory=dict, description="e.g. {'param': 'id', 'escaped': True, 'bound': True}")


class EdgeKind(StrEnum):
    CALL = "call"  # caller → callee
    RETURN = "return"
    ASSIGN = "assign"  # dataflow within a function
    PARAM = "param"  # argument → parameter
    PROPERTY = "property"  # $this->x set → read
    ROUTE_DISPATCH = "route_dispatch"  # route → handler
    MIDDLEWARE = "middleware"  # route → middleware chain
    VALIDATION = "validation"  # handler → FormRequest
    MODEL_BIND = "model_bind"  # route param → model instance
    VIEW_RENDER = "view_render"  # handler → view (with passed variables)
    VIEW_VAR = "view_var"  # variable passed → echo in view
    QUERY = "query"  # model/query builder → SQL sink
    EVENT = "event"  # dispatch → listener/job


class FlowEdge(BaseModel):
    id: str
    kind: EdgeKind
    from_id: str = Field(description="symbol id, taint node id or route id")
    to_id: str
    location: Location | None = None
    engine: Engine | str
    confidence: Confidence
    attrs: dict[str, Any] = Field(default_factory=dict, description="e.g. {'var': '$name', 'arg_index': 0}")


class Flow(BaseModel):
    """A source→sink path. `complete=True` means an engine confirmed the whole path (deterministic taint).
    `complete=False` means the index has the endpoints and some hops but the AI must connect the rest —
    this is the PHP/Laravel and JS reality: ENGINE-ASSISTED-PLUS-AI."""

    id: str
    source_id: str
    sink_id: str
    edge_ids: list[str]
    engine: Engine | str
    complete: bool
    sanitized_by: list[str] = Field(default_factory=list, description="taint node ids of sanitizers/guards on the path")
    confidence: Confidence
    notes: str | None = None
    slice_id: str | None = None


# ---------------------------------------------------------------- partition unit
class FeatureSlice(BaseModel):
    """The unit handed to ONE agent and the unit of 'analyzed with its context' in coverage.
    Built from the web surface outward: a route (or group of routes sharing a controller) + everything it
    reaches (handler, form requests, models, views, middleware, jobs) + all taint nodes/flows inside."""

    id: str
    name: str = Field(description="Human label, e.g. 'POST /api/v1/enrollments → EnrollmentController'")
    stack: Stack
    root_ids: list[str] = Field(description="Route ids (or entry symbol ids for non-web code)")
    module_route_ids: list[str] = Field(
        default_factory=list,
        description="Every route id of this slice's module (handler file/class). Equals root_ids unless the "
        "module was split for size; each split chunk still carries the whole list (the comparison surface).",
    )
    symbol_ids: list[str]
    file_paths: list[str]
    taint_node_ids: list[str]
    flow_ids: list[str]
    est_tokens: int = Field(ge=0, description="Sum of file tokens — the swarm's budget unit")
    depth: int = Field(description="Call-graph depth explored from the roots")
    truncated: bool = Field(default=False, description="True if the slice hit the size cap and was cut")


# ---------------------------------------------------------------- coverage & engine runs
class CoverageStatus(StrEnum):
    ANALYZED_IN_CONTEXT = "analyzed-in-context"  # indexed AND belongs to ≥1 slice/flow
    INDEXED_ONLY = "indexed-only"  # parsed, symbols known, but not reachable from any entry point
    PARSE_FAILED = "parse-failed"
    SKIPPED = "skipped"  # excluded by analysis-set rules (reason recorded)
    UNSUPPORTED = "unsupported"  # language has no indexer


class CoverageEntry(BaseModel):
    path: str
    language: Language
    stack: Stack | None
    status: CoverageStatus
    parser: str | None = None
    engines_run: list[str] = Field(default_factory=list)
    slice_ids: list[str] = Field(default_factory=list)
    reason: str | None = Field(default=None, description="Why skipped/unsupported/failed")


class EngineRun(BaseModel):
    engine: Engine | str
    version: str | None
    stack: Stack | None
    started_at: datetime
    finished_at: datetime | None
    exit_code: int | None
    files_in_scope: int
    findings: int
    output_path: str | None = Field(default=None, description="Raw output (SARIF/JSON) relative to run dir")
    error: str | None = None
    sandbox: str = Field(default="host", description="host | docker:<image> | node-sidecar")


class IndexSummary(BaseModel):
    """What `sastrike index` prints and what the AI gets as orientation."""

    schema_version: str = "1"
    target_root: str
    built_at: datetime
    stacks: list[Stack]
    files_indexed: int
    symbols: int
    references: int
    routes: int
    taint_sources: int
    taint_sinks: int
    flows_complete: int
    flows_partial: int
    slices: int
    engine_runs: list[EngineRun]
    coverage_by_status: dict[str, int]
