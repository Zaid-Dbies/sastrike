"""Baseline taint pattern tables for the tree-sitter indexer.

Call-name based detection: the adapter builds a short "callee text" for every call-like AST node
(e.g. ``$request->input``, ``DB::select``, ``os.system``, ``child_process.exec``) and matches it
against these regex tables to classify SOURCE / SINK / SANITIZER / GUARD occurrences. This is the
generic baseline for PHP/Laravel, Python and JS/TS; the PHP and Python/JS engine adapters refine
these with framework-aware analyzers on top of the same TaintNode shape.

Non-call occurrences (PHP superglobals, PHP echo/print, JS DOM property reads, JSX
dangerouslySetInnerHTML) are matched separately — see SUPERGLOBAL_RULES / JS_PROPERTY_RULES /
JSX_ATTR_RULES — because they are not function/method calls.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from sastrike.contracts.finding import Confidence
from sastrike.contracts.index import Language


@dataclass(frozen=True)
class CallRule:
    pattern_id: str
    name_re: re.Pattern[str]
    role: str  # source | sink | sanitizer | guard
    sub_kind: str
    confidence: Confidence
    arg_re: re.Pattern[str] | None = None  # if set, only fires when the joined argument text matches too


def _r(pattern_id: str, pattern: str, role: str, sub_kind: str, confidence: Confidence, arg: str | None = None) -> CallRule:
    return CallRule(pattern_id, re.compile(pattern), role, sub_kind, confidence, re.compile(arg) if arg else None)


# ---------------------------------------------------------------- PHP / Laravel
PHP_CALL_RULES: list[CallRule] = [
    # --- request input sources (Laravel) ---
    _r("laravel.request.input", r"^\$\w+->(input|get|all|query|post|json)$", "source", "request_input", Confidence.HIGH),
    _r("laravel.request.route", r"^\$\w+->route$", "source", "route_param", Confidence.HIGH),
    _r("laravel.request.header", r"^\$\w+->header$", "source", "header", Confidence.HIGH),
    _r("laravel.request.cookie", r"^\$\w+->cookie$", "source", "cookie", Confidence.HIGH),
    _r("laravel.request.file", r"^\$\w+->file$", "source", "file_upload", Confidence.HIGH),
    _r("laravel.request.helper", r"^request\(\)(->(input|get|all|query|post|json))?$", "source", "request_input", Confidence.HIGH),
    _r("laravel.request.helper.route", r"^request\(\)->route$", "source", "route_param", Confidence.HIGH),
    _r("laravel.request.facade", r"^Request::(input|get|all|query|post|json)$", "source", "request_input", Confidence.HIGH),
    # --- generic PHP request superglobal wrappers as functions ---
    _r("php.filter_input", r"^filter_input$", "source", "request_input", Confidence.MEDIUM),
    _r("php.getenv", r"^getenv$", "source", "env", Confidence.LOW),
    # --- SQL sinks ---
    _r("php.mysqli_query", r"^mysqli_query$", "sink", "sql", Confidence.HIGH),
    _r("php.mysql_query", r"^mysql_query$", "sink", "sql", Confidence.HIGH),
    _r("php.pdo.query", r"^\$\w+->(query|exec)$", "sink", "sql", Confidence.MEDIUM),
    _r("php.pdo.static.query", r"^PDO::query$", "sink", "sql", Confidence.MEDIUM),
    _r("laravel.db.raw", r"^DB::(raw|select|statement|unprepared|insert|update|delete)$", "sink", "sql", Confidence.HIGH),
    _r("laravel.query.raw", r"->(whereRaw|orderByRaw|selectRaw|havingRaw|groupByRaw)$", "sink", "sql", Confidence.HIGH),
    # --- shell sinks ---
    _r("php.exec", r"^(exec|shell_exec|system|passthru|proc_open|popen|pcntl_exec)$", "sink", "shell", Confidence.HIGH),
    # --- file sinks ---
    _r("php.file_read", r"^(file_get_contents|fopen|readfile|fgets)$", "sink", "file_read", Confidence.MEDIUM),
    _r("php.file_write", r"^(file_put_contents|fwrite|unlink|rename|copy)$", "sink", "file_write", Confidence.MEDIUM),
    _r("php.include", r"^(include|include_once|require|require_once)$", "sink", "file_include", Confidence.MEDIUM),
    # --- redirect ---
    _r("php.header.redirect", r"^header$", "sink", "redirect", Confidence.LOW, arg=r"Location\s*:"),
    _r("laravel.redirect", r"^redirect\(\)->(to|away)$", "sink", "redirect", Confidence.HIGH),
    # --- SSRF / outbound http ---
    _r("laravel.http.client", r"^Http::(get|post|put|patch|delete)$", "sink", "ssrf", Confidence.MEDIUM),
    # --- storage / path ---
    _r("laravel.storage", r"^Storage::(get|put|delete|exists|download|path)$", "sink", "path", Confidence.MEDIUM),
    # --- deserialize / eval ---
    _r("php.unserialize", r"^unserialize$", "sink", "deserialize", Confidence.HIGH),
    _r("php.eval", r"^eval$", "sink", "eval", Confidence.HIGH),
    # --- mass assignment ---
    _r("laravel.model.create", r"^\w+::(create)$", "sink", "mass_assignment", Confidence.MEDIUM),
    _r("laravel.model.fill", r"^\$\w+->(fill|update|forceFill)$", "sink", "mass_assignment", Confidence.MEDIUM),
    # --- sanitizers ---
    _r("laravel.e", r"^e$", "sanitizer", "e()", Confidence.HIGH),
    _r("php.htmlspecialchars", r"^htmlspecialchars$", "sanitizer", "htmlspecialchars", Confidence.HIGH),
    _r("php.intval", r"^intval$", "sanitizer", "intval", Confidence.MEDIUM),
    _r("php.escapeshellarg", r"^escapeshellarg$", "sanitizer", "escapeshellarg", Confidence.HIGH),
    _r("php.escapeshellcmd", r"^escapeshellcmd$", "sanitizer", "escapeshellcmd", Confidence.HIGH),
    _r("php.filter_var", r"^filter_var$", "sanitizer", "filter_var", Confidence.MEDIUM),
    # --- guards ---
    _r("laravel.gate", r"^Gate::(allows|denies)$", "guard", "authz_check", Confidence.HIGH),
    _r("laravel.authorize", r"^\$this->authorize$", "guard", "authz_check", Confidence.HIGH),
    _r("laravel.can", r"^\$\w+->can$", "guard", "authz_check", Confidence.MEDIUM),
]

# variable-only occurrences: PHP superglobal array access ($_GET['x'], $_POST, ...)
SUPERGLOBAL_RULES: dict[str, tuple[str, Confidence]] = {
    "$_GET": ("request_input", Confidence.HIGH),
    "$_POST": ("request_input", Confidence.HIGH),
    "$_REQUEST": ("request_input", Confidence.HIGH),
    "$_COOKIE": ("cookie", Confidence.HIGH),
    "$_SERVER": ("header", Confidence.MEDIUM),
    "$_FILES": ("file_upload", Confidence.HIGH),
}

# ---------------------------------------------------------------- Python
PY_CALL_RULES: list[CallRule] = [
    # --- Flask / Django / DRF sources ---
    _r("flask.request", r"^request\.(args|form|json|files|values|headers|cookies)(\.(get|getlist))?$",
       "source", "request_input", Confidence.HIGH),
    _r("django.request", r"^request\.(GET|POST|FILES)(\.(get|getlist))?$", "source", "request_input", Confidence.HIGH),
    _r("django.request.headers", r"^request\.(headers|META)$", "source", "header", Confidence.MEDIUM),
    _r("django.request.cookies", r"^request\.COOKIES$", "source", "cookie", Confidence.HIGH),
    _r("python.os.environ", r"^os\.environ(\.get)?$", "source", "env", Confidence.LOW),
    # --- SQL sinks ---
    _r("python.cursor.execute", r"\.(execute|executescript|executemany)$", "sink", "sql", Confidence.HIGH),
    _r("django.orm.raw", r"\.(raw|extra)$", "sink", "sql", Confidence.MEDIUM),
    # --- shell sinks ---
    _r("python.os.system", r"^os\.(system|popen|spawnl|spawnle|spawnv)$", "sink", "shell", Confidence.HIGH),
    _r("python.subprocess", r"^subprocess\.(run|call|check_call|check_output|Popen)$", "sink", "shell", Confidence.HIGH),
    # --- eval/exec/deserialize ---
    _r("python.eval", r"^(eval|exec)$", "sink", "eval", Confidence.HIGH),
    _r("python.pickle", r"^pickle\.(loads|load)$", "sink", "deserialize", Confidence.HIGH),
    _r("python.yaml.load", r"^yaml\.load$", "sink", "deserialize", Confidence.HIGH),
    _r("python.marshal", r"^marshal\.(loads|load)$", "sink", "deserialize", Confidence.MEDIUM),
    # --- file sinks ---
    _r("python.open", r"^open$", "sink", "file_read", Confidence.LOW),
    _r("python.send_file", r"^send_file$", "sink", "file_read", Confidence.MEDIUM),
    # --- templates / redirects / SSRF ---
    _r("python.render_template_string", r"^render_template_string$", "sink", "template", Confidence.HIGH),
    _r("python.redirect", r"^redirect$", "sink", "redirect", Confidence.MEDIUM),
    _r("python.requests", r"^requests\.(get|post|put|patch|delete|head|request)$", "sink", "ssrf", Confidence.MEDIUM),
    _r("python.urllib", r"^urllib(\.request)?\.urlopen$", "sink", "ssrf", Confidence.MEDIUM),
    # --- django mark_safe ---
    _r("django.mark_safe", r"^mark_safe$", "sink", "raw_html", Confidence.MEDIUM),
    # --- sanitizers ---
    _r("python.int", r"^int$", "sanitizer", "int()", Confidence.MEDIUM),
    _r("python.escape", r"\.(escape)$|^escape$", "sanitizer", "escape", Confidence.MEDIUM),
    _r("python.bleach", r"^bleach\.(clean|linkify)$", "sanitizer", "bleach", Confidence.HIGH),
    _r("python.shlex.quote", r"^shlex\.quote$", "sanitizer", "shlex.quote", Confidence.HIGH),
]

# ---------------------------------------------------------------- JS / TS / Node / React
JS_CALL_RULES: list[CallRule] = [
    # --- Express/Koa/Fastify sources are property reads (req.query etc), handled in JS_PROPERTY_RULES.
    # --- shell sinks ---
    _r("js.child_process", r"^child_process\.(exec|execSync|execFile|execFileSync|spawn|spawnSync)$",
       "sink", "shell", Confidence.HIGH),
    # --- fs sinks ---
    _r("js.fs.write", r"^fs\.(writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync)$",
       "sink", "file_write", Confidence.MEDIUM),
    _r("js.fs.read", r"^fs\.(readFile|readFileSync|createReadStream)$", "sink", "file_read", Confidence.MEDIUM),
    # --- SQL sinks ---
    _r("js.db.query", r"\.(query)$", "sink", "sql", Confidence.MEDIUM),
    _r("js.sequelize.query", r"^sequelize\.query$", "sink", "sql", Confidence.HIGH),
    _r("js.knex.raw", r"\.(raw)$", "sink", "sql", Confidence.MEDIUM),
    # --- response sinks ---
    _r("js.res.redirect", r"\.redirect$", "sink", "redirect", Confidence.MEDIUM),
    _r("js.res.send_raw", r"\.(send|render)$", "sink", "raw_html", Confidence.LOW),
    # --- eval / dynamic code ---
    _r("js.eval", r"^eval$", "sink", "eval", Confidence.HIGH),
    _r("js.new_function", r"^Function$", "sink", "eval", Confidence.HIGH),
    _r("js.vm.run", r"^vm\.runIn\w+$", "sink", "eval", Confidence.HIGH),
    _r("js.json.parse", r"^JSON\.parse$", "sink", "deserialize", Confidence.LOW),
    # --- DOM sinks (React/browser) ---
    _r("js.document.write", r"^document\.write$", "sink", "raw_html", Confidence.HIGH),
    _r("js.postMessage", r"\.postMessage$", "sink", "ssrf", Confidence.LOW),
]

RULES_BY_LANGUAGE: dict[Language, list[CallRule]] = {
    Language.PHP: PHP_CALL_RULES,
    Language.PYTHON: PY_CALL_RULES,
    Language.JAVASCRIPT: JS_CALL_RULES,
    Language.TYPESCRIPT: JS_CALL_RULES,
    Language.JSX: JS_CALL_RULES,
    Language.TSX: JS_CALL_RULES,
}

# non-call property reads that are sources by themselves (no call involved)
JS_PROPERTY_RULES: list[CallRule] = [
    _r("js.req.query", r"^req\.(query|body|params|headers|cookies)$", "source", "request_input", Confidence.HIGH),
    _r("js.location.hash", r"^(window\.)?location\.(hash|search|href)$", "source", "dom", Confidence.HIGH),
    _r("js.document.url", r"^document\.(URL|documentURI|location)$", "source", "dom", Confidence.HIGH),
    _r("js.window.location.assign", r"^(window\.)?location$", "sink", "redirect", Confidence.LOW),
]

# JSX attribute name -> sink
JSX_ATTR_RULES: dict[str, tuple[str, Confidence]] = {
    "dangerouslySetInnerHTML": ("raw_html", Confidence.HIGH),
}

# PHP echo/print of a non-literal expression -> low-confidence raw_html sink
PHP_ECHO_PATTERN_ID = "php.echo.raw"
