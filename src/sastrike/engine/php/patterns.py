"""Laravel/PHP taint pattern table — the SINGLE SOURCE OF TRUTH.

`sidecars/php-index/patterns.json` is a generated mirror of this table (see
`generate_patterns_json()` / `scripts` usage below) so dump.php and blade.php match the exact
same pattern ids. Never hand-edit patterns.json — regenerate it from here.

Each pattern:
  id           stable pattern_id, e.g. "laravel.request.input"
  role         source | sink | sanitizer | guard   (matches contracts.codeindex.TaintNode.role)
  sub_kind     a SourceKind/SinkKind value, or a free-form sanitizer/guard name
  match        how dump.php should recognize it in the AST:
                 {"type": "call", "names": [...]}                    -> bare function call
                 {"type": "static_call", "class": "DB", "methods":[...]}
                 {"type": "method_call", "methods": [...]}           -> ->method(...) on ANY receiver (heuristic)
                 {"type": "superglobal", "names": ["_GET", ...]}
                 {"type": "property_fetch", "names": [...]}          -> $x->prop (no call)
  confidence   high | medium | low
  category     normalized Finding.category (only meaningful for sink patterns used in ad-hoc findings)
  cwe          CWE id string or None
"""

from __future__ import annotations

from typing import Any

PATTERNS: list[dict[str, Any]] = [
    # ---------------------------------------------------------------- sources
    {
        "id": "laravel.request.helper",
        "role": "source",
        "sub_kind": "request_input",
        "match": {"type": "call", "names": ["request", "old"]},
        "confidence": "medium",
    },
    {
        "id": "laravel.request.method",
        "role": "source",
        "sub_kind": "request_input",
        "match": {
            "type": "method_call",
            "methods": [
                "input", "all", "get", "post", "only", "except", "query",
                "json", "getContent", "validated", "safe", "cookie",
            ],
        },
        "confidence": "low",
    },
    {
        "id": "laravel.request.file",
        "role": "source",
        "sub_kind": "file_upload",
        "match": {"type": "method_call", "methods": ["file", "hasFile", "allFiles"]},
        "confidence": "low",
    },
    {
        "id": "laravel.request.header",
        "role": "source",
        "sub_kind": "header",
        "match": {"type": "method_call", "methods": ["header", "bearerToken", "headers"]},
        "confidence": "low",
    },
    {
        "id": "laravel.request.facade",
        "role": "source",
        "sub_kind": "request_input",
        "match": {
            "type": "static_call",
            "class": "Request",
            "methods": ["input", "all", "get", "post", "only", "except", "query"],
        },
        "confidence": "medium",
    },
    {
        "id": "laravel.route.param",
        "role": "source",
        "sub_kind": "route_param",
        "match": {"type": "method_call", "methods": ["route"]},
        "confidence": "low",
    },
    {
        "id": "laravel.cookie.facade",
        "role": "source",
        "sub_kind": "cookie",
        "match": {"type": "static_call", "class": "Cookie", "methods": ["get"]},
        "confidence": "medium",
    },
    {
        "id": "php.superglobal.get",
        "role": "source",
        "sub_kind": "request_input",
        "match": {"type": "superglobal", "names": ["_GET", "_POST", "_REQUEST"]},
        "confidence": "high",
    },
    {
        "id": "php.superglobal.cookie",
        "role": "source",
        "sub_kind": "cookie",
        "match": {"type": "superglobal", "names": ["_COOKIE"]},
        "confidence": "high",
    },
    {
        "id": "php.superglobal.files",
        "role": "source",
        "sub_kind": "file_upload",
        "match": {"type": "superglobal", "names": ["_FILES"]},
        "confidence": "high",
    },
    {
        "id": "php.superglobal.server",
        "role": "source",
        "sub_kind": "header",
        "match": {"type": "superglobal", "names": ["_SERVER"]},
        "confidence": "low",
    },
    {
        "id": "laravel.env",
        "role": "source",
        "sub_kind": "env",
        "match": {"type": "call", "names": ["env", "getenv"]},
        "confidence": "low",
    },
    {
        "id": "laravel.http_client.response",
        "role": "source",
        "sub_kind": "external_response",
        "match": {"type": "static_call", "class": "Http", "methods": ["get", "post", "put", "patch", "delete"]},
        "confidence": "low",
    },
    # ---------------------------------------------------------------- sinks
    {
        "id": "laravel.db.raw",
        "role": "sink",
        "sub_kind": "sql",
        "match": {"type": "static_call", "class": "DB", "methods": ["raw", "select", "statement", "unprepared", "insert", "update", "delete"]},
        "confidence": "high",
        "category": "sqli",
        "cwe": "CWE-89",
    },
    {
        "id": "laravel.query.raw",
        "role": "sink",
        "sub_kind": "sql",
        "match": {"type": "method_call", "methods": ["whereRaw", "orWhereRaw", "orderByRaw", "selectRaw", "havingRaw", "groupByRaw", "whereColumn"]},
        "confidence": "high",
        "category": "sqli",
        "cwe": "CWE-89",
    },
    {
        "id": "php.shell",
        "role": "sink",
        "sub_kind": "shell",
        "match": {"type": "call", "names": ["exec", "shell_exec", "system", "passthru", "proc_open", "popen", "pcntl_exec"]},
        "confidence": "high",
        "category": "command-injection",
        "cwe": "CWE-78",
    },
    {
        "id": "php.file_read",
        "role": "sink",
        "sub_kind": "file_read",
        "match": {"type": "call", "names": ["file_get_contents", "fopen", "readfile", "fread", "highlight_file", "show_source"]},
        "confidence": "medium",
        "category": "path-traversal",
        "cwe": "CWE-22",
    },
    {
        "id": "php.file_write",
        "role": "sink",
        "sub_kind": "file_write",
        "match": {"type": "call", "names": ["file_put_contents", "fwrite", "unlink", "rename", "copy", "move_uploaded_file"]},
        "confidence": "medium",
        "category": "path-traversal",
        "cwe": "CWE-22",
    },
    {
        "id": "php.file_include",
        "role": "sink",
        "sub_kind": "file_include",
        "match": {"type": "call", "names": ["include", "include_once", "require", "require_once"]},
        "confidence": "medium",
        "category": "lfi",
        "cwe": "CWE-98",
    },
    {
        "id": "laravel.storage",
        "role": "sink",
        "sub_kind": "path",
        "match": {"type": "static_call", "class": "Storage", "methods": ["get", "put", "delete", "download", "path", "exists", "putFile", "putFileAs"]},
        "confidence": "medium",
        "category": "path-traversal",
        "cwe": "CWE-22",
    },
    {
        "id": "laravel.redirect",
        "role": "sink",
        "sub_kind": "redirect",
        "match": {"type": "method_call", "methods": ["to", "away"]},
        "confidence": "low",
        "category": "open-redirect",
        "cwe": "CWE-601",
    },
    {
        "id": "laravel.http_client.request",
        "role": "sink",
        "sub_kind": "ssrf",
        "match": {"type": "static_call", "class": "Http", "methods": ["get", "post", "put", "patch", "delete", "withUrl"]},
        "confidence": "medium",
        "category": "ssrf",
        "cwe": "CWE-918",
    },
    {
        "id": "php.deserialize",
        "role": "sink",
        "sub_kind": "deserialize",
        "match": {"type": "call", "names": ["unserialize"]},
        "confidence": "high",
        "category": "insecure-deserialization",
        "cwe": "CWE-502",
    },
    {
        "id": "php.eval",
        "role": "sink",
        "sub_kind": "eval",
        "match": {"type": "call", "names": ["eval", "create_function", "assert"]},
        "confidence": "high",
        "category": "code-injection",
        "cwe": "CWE-95",
    },
    {
        "id": "laravel.model.mass_assignment",
        "role": "sink",
        "sub_kind": "mass_assignment",
        "match": {"type": "method_call", "methods": ["create", "fill", "update", "forceFill", "forceCreate"]},
        "confidence": "low",
        "category": "mass-assignment",
        "cwe": "CWE-915",
    },
    {
        "id": "php.xml.entity",
        "role": "sink",
        "sub_kind": "xpath",
        "match": {"type": "call", "names": ["simplexml_load_string", "simplexml_load_file"]},
        "confidence": "medium",
        "category": "xxe",
        "cwe": "CWE-611",
    },
    {
        "id": "php.crypto.weak",
        "role": "sink",
        "sub_kind": "crypto",
        "match": {"type": "call", "names": ["md5", "sha1", "crc32"]},
        "confidence": "low",
        "category": "weak-crypto",
        "cwe": "CWE-327",
    },
    {
        "id": "php.log",
        "role": "sink",
        "sub_kind": "log",
        "match": {"type": "static_call", "class": "Log", "methods": ["info", "debug", "warning", "error", "emergency", "notice"]},
        "confidence": "low",
        "category": "log-injection",
        "cwe": "CWE-117",
    },
    # ---------------------------------------------------------------- sanitizers
    {
        "id": "laravel.e",
        "role": "sanitizer",
        "sub_kind": "e()",
        "match": {"type": "call", "names": ["e", "htmlspecialchars", "htmlentities", "strip_tags"]},
        "confidence": "high",
    },
    {
        "id": "php.intval",
        "role": "sanitizer",
        "sub_kind": "intval",
        "match": {"type": "call", "names": ["intval", "floatval", "boolval"]},
        "confidence": "high",
    },
    {
        "id": "php.escapeshellarg",
        "role": "sanitizer",
        "sub_kind": "escapeshellarg",
        "match": {"type": "call", "names": ["escapeshellarg", "escapeshellcmd"]},
        "confidence": "high",
    },
    {
        "id": "php.basename",
        "role": "sanitizer",
        "sub_kind": "basename",
        "match": {"type": "call", "names": ["basename", "realpath"]},
        "confidence": "medium",
    },
    {
        "id": "laravel.validator",
        "role": "sanitizer",
        "sub_kind": "validated",
        "match": {"type": "method_call", "methods": ["validate", "validated", "safe"]},
        "confidence": "medium",
    },
    # ---------------------------------------------------------------- guards
    {
        "id": "laravel.gate",
        "role": "guard",
        "sub_kind": "authz_check",
        "match": {"type": "static_call", "class": "Gate", "methods": ["allows", "denies", "authorize", "check", "any", "none"]},
        "confidence": "high",
    },
    {
        "id": "laravel.authorize",
        "role": "guard",
        "sub_kind": "authz_check",
        "match": {"type": "method_call", "methods": ["authorize", "can", "cannot"]},
        "confidence": "medium",
    },
]


def generate_patterns_json() -> str:
    """Render the table as JSON text for sidecars/php-index/patterns.json."""
    import json

    return json.dumps(PATTERNS, indent=2, sort_keys=False) + "\n"


if __name__ == "__main__":
    import pathlib

    out = pathlib.Path(__file__).resolve().parents[4] / "sidecars" / "php-index" / "patterns.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(generate_patterns_json())
    print(f"wrote {out}")
