"""Taint pattern tables for the Python AST indexer (Flask / Django / FastAPI).

Kept deliberately declarative (dicts + small dataclasses) so `ast_indexer.py` can match against them
without hardcoding framework knowledge inline, and so tests can assert against the tables directly.

sub_kind values line up with `sastrike.contracts.codeindex.SourceKind` / `SinkKind` string values.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass


@dataclass(frozen=True)
class Spec:
    pattern_id: str
    sub_kind: str
    confidence: str = "high"  # high | medium | low
    note: str | None = None


# ---------------------------------------------------------------------------------- sources
# Attribute access sources: `<owner-suffix>.<attr>` where owner-suffix is the last dotted segment of the
# object the attribute is read from as written in source (e.g. `request.args` -> owner "request", attr "args").
ATTR_SOURCES: dict[tuple[str, str], Spec] = {
    # Flask
    ("request", "args"): Spec("python.flask.request.args", "request_input"),
    ("request", "form"): Spec("python.flask.request.form", "request_input"),
    ("request", "values"): Spec("python.flask.request.values", "request_input"),
    ("request", "json"): Spec("python.flask.request.json", "request_input"),
    ("request", "files"): Spec("python.flask.request.files", "file_upload"),
    ("request", "headers"): Spec("python.flask.request.headers", "header"),
    ("request", "cookies"): Spec("python.flask.request.cookies", "cookie"),
    ("request", "data"): Spec("python.flask.request.data", "request_input"),
    ("request", "view_args"): Spec("python.flask.request.view_args", "route_param"),
    # Django
    ("request", "GET"): Spec("python.django.request.GET", "request_input"),
    ("request", "POST"): Spec("python.django.request.POST", "request_input"),
    ("request", "FILES"): Spec("python.django.request.FILES", "file_upload"),
    ("request", "COOKIES"): Spec("python.django.request.COOKIES", "cookie"),
    ("request", "META"): Spec("python.django.request.META", "header"),
    ("request", "body"): Spec("python.django.request.body", "request_input"),
    # generic
    ("sys", "argv"): Spec("python.sys.argv", "cli_arg"),
    ("os", "environ"): Spec("python.os.environ", "env", confidence="low"),
}

# Calls that are themselves sources: dotted-callee -> Spec
CALL_SOURCES: dict[str, Spec] = {
    "request.get_json": Spec("python.flask.request.get_json", "request_input"),
    "input": Spec("python.builtins.input", "cli_arg"),
    "os.environ.get": Spec("python.os.environ.get", "env", confidence="low"),
    "os.getenv": Spec("python.os.getenv", "env", confidence="low"),
}

# FastAPI parameter-default markers: a function parameter whose default is one of these calls is a source.
FASTAPI_PARAM_SOURCES: dict[str, Spec] = {
    "Query": Spec("python.fastapi.Query", "request_input"),
    "Body": Spec("python.fastapi.Body", "request_input"),
    "Path": Spec("python.fastapi.Path", "route_param"),
    "Form": Spec("python.fastapi.Form", "request_input"),
    "Header": Spec("python.fastapi.Header", "header"),
    "Cookie": Spec("python.fastapi.Cookie", "cookie"),
}


# ---------------------------------------------------------------------------------- sinks
# Suffix (last attribute segment) sinks that fire regardless of argument shape.
UNCONDITIONAL_CALL_SUFFIX_SINKS: dict[str, Spec] = {
    "os.system": Spec("python.os.system", "shell"),
    "os.popen": Spec("python.os.popen", "shell"),
    "eval": Spec("python.builtins.eval", "eval"),
    "exec": Spec("python.builtins.exec", "eval"),
    "compile": Spec("python.builtins.compile", "eval", confidence="medium"),
    "pickle.loads": Spec("python.pickle.loads", "deserialize"),
    "pickle.load": Spec("python.pickle.load", "deserialize"),
    "marshal.loads": Spec("python.marshal.loads", "deserialize"),
    "jsonpickle.decode": Spec("python.jsonpickle.decode", "deserialize"),
    "render_template_string": Spec("python.flask.render_template_string", "template"),
    "flask.render_template_string": Spec("python.flask.render_template_string", "template"),
    "redirect": Spec("python.flask.redirect", "redirect"),
    "Markup": Spec("python.jinja.Markup", "raw_html"),
    "mark_safe": Spec("python.django.mark_safe", "raw_html"),
    "format_html": Spec("python.django.format_html", "raw_html", confidence="medium",
                         note="format_html escapes {} placeholders; flagged low-confidence for misuse (e.g. building the format string itself from input)"),
}

# Call-name suffixes (last segment) that are sinks only when the FIRST positional argument is not a
# literal (str/bytes constant) -- i.e. the dangerous shape is dynamic/concatenated content.
NONLITERAL_FIRST_ARG_SINKS: dict[str, Spec] = {
    "execute": Spec("python.dbapi.cursor.execute", "sql"),
    "executemany": Spec("python.dbapi.cursor.executemany", "sql"),
    "executescript": Spec("python.dbapi.cursor.executescript", "sql"),
    "raw": Spec("python.django.queryset.raw", "sql"),
    "extra": Spec("python.django.queryset.extra", "sql"),
    "RawSQL": Spec("python.django.RawSQL", "sql"),
    "open": Spec("python.builtins.open", "file_read"),
    "send_file": Spec("python.flask.send_file", "file_read"),
    "send_from_directory": Spec("python.flask.send_from_directory", "file_read"),
}

# Sinks whose dangerous argument is NOT the first positional one (index override; default is 0).
NONLITERAL_ARG_INDEX: dict[str, int] = {
    "send_from_directory": 1,  # send_from_directory(directory, path) -- `path` is the tainted one
}

# `os.path.join(base, *parts)` -- any part (not just the first) may be attacker-controlled.
PATH_JOIN_ANY_ARG_SINK = Spec("python.os.path.join", "path", confidence="low")

# requests/httpx/urllib: SSRF sinks when the URL argument is not a literal.
SSRF_DOTTED_PREFIXES: dict[str, Spec] = {
    "requests.": Spec("python.requests.call", "ssrf"),
    "httpx.": Spec("python.httpx.call", "ssrf"),
}
SSRF_EXACT: dict[str, Spec] = {
    "urllib.request.urlopen": Spec("python.urllib.urlopen", "ssrf"),
}

# yaml.load without an explicit SafeLoader -> deserialize sink (checked specially: needs kwargs).
YAML_LOAD = Spec("python.yaml.load", "deserialize")

# subprocess.* -> shell sink if shell=True kwarg or the command argument is string-shaped (not a list).
SUBPROCESS_PREFIX = "subprocess."
SUBPROCESS_SPEC = Spec("python.subprocess.call", "shell")

# logging.<level>(...) with a non-literal argument -> low-confidence log-injection sink.
LOGGING_METHODS = {"debug", "info", "warning", "warn", "error", "critical", "exception", "log"}
LOGGING_SPEC = Spec("python.logging.call", "log", confidence="low")

# hashlib weak digests used (heuristically) for password hashing.
WEAK_HASH_DOTTED = {
    "hashlib.md5": Spec("python.hashlib.md5", "crypto", confidence="low"),
    "hashlib.sha1": Spec("python.hashlib.sha1", "crypto", confidence="low"),
}

# XML parsing with entity resolution enabled.
XML_PARSE_SUFFIXES = {"fromstring", "parse", "XMLParser"}
XML_PARSE_SPEC = Spec("python.xml.resolve_entities", "deserialize", confidence="low")

# Template(...).render(...) with a user-built template string.
TEMPLATE_CTORS = {"Template", "jinja2.Template"}
TEMPLATE_RENDER_SPEC = Spec("python.jinja.Template.render", "template")


# ---------------------------------------------------------------------------------- sanitizers
SANITIZER_CALL_SUFFIX: dict[str, str] = {
    "int": "int()",
    "float": "float()",
    "quote": "shlex.quote",
    "escape": "markupsafe.escape",  # also matches html.escape by suffix; both are legitimate sanitizers
    "clean": "bleach.clean",
    "basename": "os.path.basename",
    "secure_filename": "secure_filename",
}


# ---------------------------------------------------------------------------------- guards
GUARD_DECORATOR_SUFFIXES = {"login_required", "permission_required"}
GUARD_ATTR = ("current_user", "is_authenticated")
DRF_GUARD_ASSIGN_NAME = "permission_classes"


def dotted(node: ast.AST | None) -> str | None:
    """Best-effort dotted text for a Name/Attribute/Call chain, e.g. `a.b.c` or (for a Call) its callee."""
    if node is None:
        return None
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    return None


def match_dotted(name: str | None, pattern: str) -> bool:
    """True if `name`'s trailing segments equal `pattern` (bare pattern -> match last segment only)."""
    if not name:
        return False
    if "." not in pattern:
        return name.rsplit(".", 1)[-1] == pattern
    nparts = name.split(".")
    pparts = pattern.split(".")
    return nparts[-len(pparts):] == pparts


def route_param_names(path: str) -> list[str]:
    """Extract param names from Flask (`<int:id>`) / Django (`<int:pk>`) / FastAPI (`{id}`) path syntax."""
    import re

    names: list[str] = []
    for m in re.finditer(r"<(?:[a-zA-Z_][a-zA-Z0-9_]*:)?([a-zA-Z_][a-zA-Z0-9_]*)>", path):
        names.append(m.group(1))
    for m in re.finditer(r"\{([a-zA-Z_][a-zA-Z0-9_]*)(?::[^}]*)?\}", path):
        names.append(m.group(1))
    return names


__all__ = [
    "ATTR_SOURCES",
    "CALL_SOURCES",
    "DRF_GUARD_ASSIGN_NAME",
    "FASTAPI_PARAM_SOURCES",
    "GUARD_ATTR",
    "GUARD_DECORATOR_SUFFIXES",
    "LOGGING_METHODS",
    "LOGGING_SPEC",
    "NONLITERAL_ARG_INDEX",
    "NONLITERAL_FIRST_ARG_SINKS",
    "PATH_JOIN_ANY_ARG_SINK",
    "SANITIZER_CALL_SUFFIX",
    "SSRF_DOTTED_PREFIXES",
    "SSRF_EXACT",
    "SUBPROCESS_PREFIX",
    "SUBPROCESS_SPEC",
    "TEMPLATE_CTORS",
    "TEMPLATE_RENDER_SPEC",
    "UNCONDITIONAL_CALL_SUFFIX_SINKS",
    "WEAK_HASH_DOTTED",
    "XML_PARSE_SPEC",
    "XML_PARSE_SUFFIXES",
    "YAML_LOAD",
    "Spec",
    "dotted",
    "match_dotted",
    "route_param_names",
]
