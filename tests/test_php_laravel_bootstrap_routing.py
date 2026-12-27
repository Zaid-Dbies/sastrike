"""Route prefix and middleware for a Laravel 11+ app, which has no RouteServiceProvider.

There the route files are named in bootstrap/app.php:
`->withRouting(web: ..., api: ..., apiPrefix: ..., then: function () {...})`. Laravel wraps the
web file(s) in the 'web' middleware group and the api file(s) in the 'api' group plus a URL
prefix ('api' unless apiPrefix says otherwise), and runs the `then` closure for anything extra.

The fixture holds two apps in subdirectories. `backend` passes a list of api files, a custom
apiPrefix and a `then` closure; `storefront` passes an apiPrefix that is not a literal string.
Docker-free: the adapter reads php-parser's recorded output for tests/fixtures/php/laravel-modern.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from php_test_helpers import FIXTURES_DIR, build_ctx

from sastrike.contracts.codeindex import Route
from sastrike.contracts.index import Stack
from sastrike.engine.base import EngineContext
from sastrike.engine.php._dump_reader import RouteFileGroup, parse_dump_jsonl
from sastrike.engine.php.laravel import LaravelAdapter

MODERN_ROOT = FIXTURES_DIR / "laravel-modern"
MODERN_DUMP = FIXTURES_DIR / "laravel-modern.dump.jsonl"


@pytest.fixture
def ctx(tmp_path: Path) -> EngineContext:
    run_dir = tmp_path / "run"
    c = build_ctx(run_dir=run_dir, engine_name="laravel", target_root=MODERN_ROOT)
    php_parser_out = run_dir / "engines" / "php-parser"
    php_parser_out.mkdir(parents=True, exist_ok=True)
    shutil.copy(MODERN_DUMP, php_parser_out / "dump.jsonl")
    return c


async def _routes(ctx: EngineContext) -> list[Route]:
    result = await LaravelAdapter().run(ctx)
    assert result.run.error is None
    return result.routes


def _in_file(routes: list[Route], file: str) -> list[Route]:
    return sorted((r for r in routes if r.location.path == file), key=lambda r: r.path)


def test_reader_keeps_what_bootstrap_applies_to_each_route_file():
    parsed = parse_dump_jsonl(MODERN_DUMP, file_stack={}, primary_stack=Stack.PHP_LARAVEL)
    assert sorted(parsed.route_file_groups, key=lambda g: g.route_file) == [
        RouteFileGroup(route_file="backend/routes/api.php", prefix="api/v2", middleware=("api",)),
        RouteFileGroup(route_file="backend/routes/partners.php", prefix="api/v2", middleware=("api",)),
        RouteFileGroup(route_file="backend/routes/web.php", prefix="", middleware=("web",)),
        RouteFileGroup(route_file="storefront/routes/api.php", prefix=None, middleware=("api",)),
    ]


async def test_api_file_named_in_bootstrap_gets_the_api_prefix(ctx):
    api = _in_file(await _routes(ctx), "backend/routes/api.php")
    assert [r.path for r in api] == ["/api/v2/orders", "/api/v2/orders/import"]
    assert {r.group_prefix for r in api} == {"api/v2"}


async def test_every_api_file_in_a_list_gets_the_api_prefix(ctx):
    (partner,) = _in_file(await _routes(ctx), "backend/routes/partners.php")
    assert partner.path == "/api/v2/partners/{partner}"
    assert partner.params == ["partner"]


async def test_bootstrap_route_files_carry_their_middleware_group(ctx):
    routes = await _routes(ctx)
    assert all("api" in r.middleware for r in _in_file(routes, "backend/routes/api.php"))
    assert all("api" in r.middleware for r in _in_file(routes, "backend/routes/partners.php"))
    assert all("web" in r.middleware for r in _in_file(routes, "backend/routes/web.php"))


async def test_web_file_named_in_bootstrap_keeps_its_paths(ctx):
    web = _in_file(await _routes(ctx), "backend/routes/web.php")
    assert [r.path for r in web] == ["/", "/orders"]


async def test_group_in_bootstrap_then_closure_applies_to_its_route_file(ctx):
    (webhook,) = _in_file(await _routes(ctx), "backend/routes/webhooks.php")
    assert webhook.path == "/hooks/stripe"
    assert "api" in webhook.middleware


async def test_api_prefix_that_is_not_a_literal_leaves_the_path_as_written(ctx):
    (catalog,) = _in_file(await _routes(ctx), "storefront/routes/api.php")
    assert catalog.path == "/catalog"
    assert "api" in catalog.middleware


async def test_bootstrap_routing_keeps_handler_binding_and_auth_facts(ctx):
    listing, _import = _in_file(await _routes(ctx), "backend/routes/api.php")
    assert listing.handler_symbol_id is not None
    assert listing.auth_required is True
    assert _import.auth_required is False


async def test_unauthenticated_mutating_route_is_flagged_under_bootstrap_api_prefix(ctx):
    result = await LaravelAdapter().run(ctx)
    unauth = [f for f in result.findings if f.category == "unauthenticated-mutating-route"]
    assert [(f.location.path, f.location.start_line) for f in unauth] == [("backend/routes/api.php", 7)]
    assert "/api/v2/orders/import" in unauth[0].title
