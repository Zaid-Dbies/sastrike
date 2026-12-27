"""End-to-end (but Docker-free) test of LaravelAdapter: it reads php-parser's recorded dump.jsonl
straight off disk (copied into <run_dir>/engines/php-parser/dump.jsonl, exactly where the real
pipeline would leave it — PhpParserAdapter.name is "php-parser", hyphenated) and runs its
pure-python semantics. No Docker needed since laravel.py never shells out."""

from __future__ import annotations

import shutil

import pytest
from php_test_helpers import FIXTURES_DIR, build_ctx

from sastrike.engine.php.laravel import LaravelAdapter


@pytest.fixture
def ctx(tmp_path):
    run_dir = tmp_path / "run"
    c = build_ctx(run_dir=run_dir, engine_name="laravel")
    php_parser_out = run_dir / "engines" / "php-parser"
    php_parser_out.mkdir(parents=True, exist_ok=True)
    shutil.copy(FIXTURES_DIR / "laravel-sample.dump.jsonl", php_parser_out / "dump.jsonl")
    return c


async def test_laravel_adapter_available_without_docker():
    ok, _msg = LaravelAdapter().available()
    assert ok is True


async def test_route_handler_resolution_and_auth(ctx):
    result = await LaravelAdapter().run(ctx)
    assert result.run.error is None

    preview = next(r for r in result.routes if r.path == "/posts/{post}/preview")
    assert preview.handler_symbol_id is not None
    assert preview.auth_required is True

    # routes/api.php is the `api:` file of bootstrap/app.php's withRouting(), so it answers under /api
    sanctum_store = next(r for r in result.routes if r.path == "/api/posts" and "POST" in r.methods)
    assert sanctum_store.location.path == "routes/api.php"
    assert sanctum_store.auth_required is True
    assert sanctum_store.handler_symbol_id is not None
    assert sanctum_store.middleware == ["api", "auth:sanctum"]


async def test_web_routes_keep_their_paths_and_gain_the_web_group(ctx):
    result = await LaravelAdapter().run(ctx)
    reindex = next(r for r in result.routes if r.path == "/admin/reindex")
    assert reindex.location.path == "routes/web.php"
    assert reindex.middleware == ["web"]


async def test_route_model_binding(ctx):
    result = await LaravelAdapter().run(ctx)
    # PostController::destroy(Request $request, $post) has an untyped $post — no binding expected.
    # PostController::preview(Request $request, $post) same. Neither typed to Post, so bindings empty
    # is the CORRECT result here (documents the heuristic's honest limits, not a false claim).
    preview = next(r for r in result.routes if r.path == "/posts/{post}/preview")
    assert preview.route_model_bindings == {}


async def test_validation_edge_to_form_request(ctx):
    result = await LaravelAdapter().run(ctx)
    from sastrike.contracts.codeindex import EdgeKind

    validation_edges = [e for e in result.edges if e.kind == EdgeKind.VALIDATION]
    assert validation_edges, "PostController::store(StorePostRequest $request) should get a VALIDATION edge"


async def test_mass_assignment_finding(ctx):
    result = await LaravelAdapter().run(ctx)
    mass = [f for f in result.findings if f.category == "mass-assignment"]
    assert len(mass) == 1
    assert mass[0].cwe == "CWE-915"
    assert "Post" in mass[0].location.path or "Post" in mass[0].title


async def test_unauthenticated_mutating_route_finding(ctx):
    result = await LaravelAdapter().run(ctx)
    unauth = [f for f in result.findings if f.category == "unauthenticated-mutating-route"]
    assert len(unauth) == 1
    assert unauth[0].location.path == "routes/web.php"
    assert unauth[0].cwe == "CWE-306"
    # the read-only GET /api/status decoy must NOT be flagged
    assert not any("/api/status" in f.snippet for f in unauth)


async def test_no_op_for_non_laravel_stack(tmp_path):
    from sastrike.contracts.index import Stack

    run_dir = tmp_path / "run2"
    c = build_ctx(run_dir=run_dir, engine_name="laravel", stack=Stack.PHP_GENERIC)
    result = await LaravelAdapter().run(c)
    assert result.routes == []
    assert result.findings == []
    assert result.run.error is None


async def test_missing_php_parser_output_reports_error(tmp_path):
    run_dir = tmp_path / "run3"
    c = build_ctx(run_dir=run_dir, engine_name="laravel")
    result = await LaravelAdapter().run(c)
    assert result.run.error is not None
    assert "php-parser" in result.run.error
