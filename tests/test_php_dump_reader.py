"""Unit tests for _dump_reader.parse_dump_jsonl against RECORDED dump.php output (no Docker
needed — the JSONL fixtures were produced once by running dump.php inside the php-tools image
and committed under tests/fixtures/php/*.dump.jsonl)."""

from __future__ import annotations

from php_test_helpers import FIXTURES_DIR

from sastrike.contracts.codeindex import SymbolKind
from sastrike.contracts.index import Stack
from sastrike.engine.php._dump_reader import parse_dump_jsonl

LARAVEL_DUMP = FIXTURES_DIR / "laravel-sample.dump.jsonl"
POLYGLOT_DUMP = FIXTURES_DIR / "sample-polyglot.dump.jsonl"


def _laravel_file_stack() -> dict[str, Stack]:
    # every file in the fixture belongs to the laravel stack
    return {}


def test_laravel_sample_symbols_and_kinds():
    parsed = parse_dump_jsonl(LARAVEL_DUMP, file_stack=_laravel_file_stack(), primary_stack=Stack.PHP_LARAVEL)
    kinds = {s.kind for s in parsed.symbols}
    assert SymbolKind.MODEL in kinds
    assert SymbolKind.CONTROLLER in kinds
    assert SymbolKind.FORM_REQUEST in kinds
    assert SymbolKind.MIDDLEWARE in kinds
    assert SymbolKind.METHOD in kinds

    post_model = next(s for s in parsed.symbols if s.qualified_name == "App\\Models\\Post")
    assert post_model.kind == SymbolKind.MODEL
    assert post_model.attrs["guarded"] == []
    assert post_model.attrs["fillable"] == []
    assert "author" in post_model.attrs["relations"]
    assert "comments" in post_model.attrs["relations"]

    form_request = next(s for s in parsed.symbols if s.qualified_name == "App\\Http\\Requests\\StorePostRequest")
    assert form_request.kind == SymbolKind.FORM_REQUEST
    assert form_request.attrs["rules"]["title"] == "required|string|max:255"

    middleware_sym = next(s for s in parsed.symbols if s.kind == SymbolKind.MIDDLEWARE)
    assert middleware_sym.name == "EnsureUserIsAdmin"


def test_laravel_sample_routes():
    parsed = parse_dump_jsonl(LARAVEL_DUMP, file_stack=_laravel_file_stack(), primary_stack=Stack.PHP_LARAVEL)
    assert len(parsed.routes) == 9

    preview = next(r for r in parsed.routes if r.path == "/posts/{post}/preview")
    assert preview.methods == ["GET"]
    assert preview.params == ["post"]
    assert "auth" in preview.middleware
    assert preview.handler_raw == "PostController::preview"

    admin_route = next(r for r in parsed.routes if r.path == "/admin/posts/{post}")
    assert admin_route.group_prefix == "admin"
    assert set(admin_route.middleware) == {"auth", "admin"}
    assert admin_route.name == "admin.posts.destroy"

    reindex = next(r for r in parsed.routes if r.path == "/admin/reindex")
    assert reindex.middleware == []  # decoy: no auth middleware at all

    sanctum_route = next(r for r in parsed.routes if r.path == "/posts" and "POST" in r.methods)
    assert sanctum_route.middleware == ["auth:sanctum"]


def test_laravel_sample_middleware():
    parsed = parse_dump_jsonl(LARAVEL_DUMP, file_stack=_laravel_file_stack(), primary_stack=Stack.PHP_LARAVEL)
    assert len(parsed.middleware) == 12
    aliases = {m.alias for m in parsed.middleware}
    assert "admin" in aliases
    assert "auth" in aliases
    global_ones = [m for m in parsed.middleware if m.global_]
    assert any(m.alias == "TrimStrings" for m in global_ones)
    csrf = [m for m in parsed.middleware if m.category == "csrf"]
    assert csrf, "VerifyCsrfToken should be categorized as csrf"


def test_laravel_sample_taint_nodes():
    parsed = parse_dump_jsonl(LARAVEL_DUMP, file_stack=_laravel_file_stack(), primary_stack=Stack.PHP_LARAVEL)
    sql_sinks = [t for t in parsed.taint_nodes if t.sub_kind == "sql" and t.role == "sink"]
    assert len(sql_sinks) >= 2  # whereRaw + DB::statement
    sources = [t for t in parsed.taint_nodes if t.role == "source" and t.sub_kind == "request_input"]
    assert sources
    shell_sinks = [t for t in parsed.taint_nodes if t.sub_kind == "shell"]
    assert shell_sinks, "shell_exec in DashboardController::reindex should be a shell taint sink"
    mass_assignment_sinks = [t for t in parsed.taint_nodes if t.sub_kind == "mass_assignment"]
    assert mass_assignment_sinks


def test_laravel_sample_qn_index_resolves_methods():
    parsed = parse_dump_jsonl(LARAVEL_DUMP, file_stack=_laravel_file_stack(), primary_stack=Stack.PHP_LARAVEL)
    key = ("app/Http/Controllers/PostController.php", "App\\Http\\Controllers\\PostController::store")
    assert key in parsed.qn_index
    assert parsed.symbol_meta[key]["kind"] == "method"


def test_polyglot_sample_still_parses():
    parsed = parse_dump_jsonl(POLYGLOT_DUMP, file_stack={}, primary_stack=Stack.PHP_LARAVEL)
    assert parsed.routes
    assert any(r.path == "/user/{id}" for r in parsed.routes)
    sql_sinks = [t for t in parsed.taint_nodes if t.sub_kind == "sql"]
    assert sql_sinks
    assert parsed.errors == 0
