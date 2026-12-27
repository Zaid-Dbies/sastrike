"""Route-to-controller binding and auth facts for a Laravel 5-7 style app.

In that style the route files name controllers by bare string ('ReportController@index', or just
'Ping' for an invokable one) and the namespace comes from somewhere else: RouteServiceProvider for
the whole file, `Route::namespace()` or a `Route::group([...])` array for part of it. Controllers
also declare auth in their constructor (`$this->middleware('auth')`) instead of on the route.

The fixture has three classes called ReportController (base, Api and Admin namespaces) so a
binding that only matches on the short class name cannot pass. Docker-free: the adapter reads
php-parser's recorded output for tests/fixtures/php/laravel-legacy.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from php_test_helpers import FIXTURES_DIR, build_ctx

from sastrike.contracts.codeindex import Reference, ReferenceKind, Route
from sastrike.contracts.finding import Location
from sastrike.contracts.index import Stack
from sastrike.engine.base import EngineContext
from sastrike.engine.php._dump_reader import parse_dump_jsonl
from sastrike.engine.php.laravel import (
    LaravelAdapter,
    _constructor_middleware,
    _is_sign_in_route,
    _prefixed_path,
    _provider_group_for,
    _provider_groups,
)

LEGACY_ROOT = FIXTURES_DIR / "laravel-legacy"
LEGACY_DUMP = FIXTURES_DIR / "laravel-legacy.dump.jsonl"
CONTROLLERS = "App\\Http\\Controllers"


@pytest.fixture
def ctx(tmp_path: Path) -> EngineContext:
    run_dir = tmp_path / "run"
    c = build_ctx(run_dir=run_dir, engine_name="laravel", target_root=LEGACY_ROOT)
    php_parser_out = run_dir / "engines" / "php-parser"
    php_parser_out.mkdir(parents=True, exist_ok=True)
    shutil.copy(LEGACY_DUMP, php_parser_out / "dump.jsonl")
    return c


@pytest.fixture
def qn_by_id() -> dict[str, str]:
    parsed = parse_dump_jsonl(LEGACY_DUMP, file_stack={}, primary_stack=Stack.PHP_LARAVEL)
    return {s.id: s.qualified_name for s in parsed.symbols}


async def _routes(ctx: EngineContext) -> list[Route]:
    result = await LaravelAdapter().run(ctx)
    assert result.run.error is None
    return result.routes


def _route(routes: list[Route], file: str, path: str) -> Route:
    matches = [r for r in routes if r.location.path == file and r.path == path]
    assert len(matches) == 1, f"expected one route {path} in {file}, got {[(r.location.path, r.path) for r in routes]}"
    return matches[0]


def _handler(route: Route, qn_by_id: dict[str, str]) -> str | None:
    return qn_by_id.get(route.handler_symbol_id) if route.handler_symbol_id else None


async def test_string_handler_takes_namespace_given_literally_in_provider(ctx, qn_by_id):
    route = _route(await _routes(ctx), "routes/api.php", "/api/reports")
    assert _handler(route, qn_by_id) == f"{CONTROLLERS}\\Api\\ReportController::index"


async def test_string_handler_takes_namespace_from_provider_property(ctx, qn_by_id):
    route = _route(await _routes(ctx), "routes/web.php", "/reports")
    assert _handler(route, qn_by_id) == f"{CONTROLLERS}\\ReportController::index"


async def test_bare_class_string_binds_to_invoke(ctx, qn_by_id):
    route = _route(await _routes(ctx), "routes/api.php", "/api/ping")
    assert _handler(route, qn_by_id) == f"{CONTROLLERS}\\Api\\Ping::__invoke"


async def test_fluent_namespace_group_is_appended_to_provider_namespace(ctx, qn_by_id):
    route = _route(await _routes(ctx), "routes/web.php", "/staff/reports")
    assert _handler(route, qn_by_id) == f"{CONTROLLERS}\\Admin\\ReportController::index"


async def test_array_group_keeps_its_routes_and_attributes(ctx, qn_by_id):
    route = _route(await _routes(ctx), "routes/web.php", "/admin/reports")
    assert _handler(route, qn_by_id) == f"{CONTROLLERS}\\Admin\\ReportController::index"
    assert {"auth", "can:admin"} <= set(route.middleware)
    assert route.auth_required is True


async def test_action_array_on_a_route_gives_handler_middleware_and_name(ctx, qn_by_id):
    route = _route(await _routes(ctx), "routes/web.php", "/account/update")
    assert _handler(route, qn_by_id) == f"{CONTROLLERS}\\AccountController::update"
    assert route.name == "account.update"
    assert route.auth_required is True


async def test_constructor_auth_middleware_marks_route_authenticated(ctx):
    route = _route(await _routes(ctx), "routes/web.php", "/reports")
    assert "auth" in route.middleware
    assert route.auth_required is True


async def test_constructor_middleware_does_not_leak_to_same_named_controller(ctx):
    route = _route(await _routes(ctx), "routes/api.php", "/api/reports")
    assert "auth" not in route.middleware
    assert route.auth_required is False


async def test_constructor_middleware_only_applies_to_listed_method(ctx):
    routes = await _routes(ctx)
    assert _route(routes, "routes/web.php", "/account/edit").auth_required is True
    assert _route(routes, "routes/web.php", "/account").auth_required is False


async def test_constructor_middleware_except_applies_to_unlisted_method(ctx):
    route = _route(await _routes(ctx), "routes/web.php", "/account/export")
    assert "verified" in route.middleware
    assert route.auth_required is True


async def test_options_array_except_leaves_the_named_methods_public(ctx):
    """`$this->middleware('auth', ['except' => ['login', 'register']])`: the form the jwt-auth guide
    and Laravel 5.0-5.2 use. A login route marked as needing a login is a wrong fact, and it is given
    to both AI steps."""
    routes = await _routes(ctx)
    for public in ("/session/login", "/session/register"):
        route = _route(routes, "routes/web.php", public)
        assert "auth" not in route.middleware, public
        assert route.auth_required is False, public
    logout = _route(routes, "routes/web.php", "/session/logout")
    assert "auth" in logout.middleware
    assert logout.auth_required is True


async def test_options_array_only_applies_to_the_named_method(ctx):
    routes = await _routes(ctx)
    assert "verified" in _route(routes, "routes/web.php", "/session/profile").middleware
    assert "verified" not in _route(routes, "routes/web.php", "/session/logout").middleware


CONTROLLER = "App\\Http\\Controllers\\TokenController"


def _registered(options: str | None, *, chained: tuple[str, str] | None = None) -> list:
    """What is read from `$this->middleware('auth', <options>)` in TokenController's constructor."""
    file = "app/Http/Controllers/TokenController.php"

    def call(target: str, args: str) -> Reference:
        return Reference(
            id=f"{file}:{target}", kind=ReferenceKind.CALL, from_symbol_id="ctor", target_name=target,
            location=Location(path=file, start_line=9), args_summary=args,
        )

    registration = call(f"{CONTROLLER}->middleware", "'auth'")
    references = [registration]
    if chained:
        references.append(call(f"(chain)->{chained[0]}", chained[1]))
    more_arguments = {registration.id: options} if options is not None else {}
    return _constructor_middleware(references, {"ctor": f"{CONTROLLER}::__construct"}, more_arguments)[CONTROLLER]


@pytest.mark.parametrize(
    ("options", "only", "except_"),
    [
        ("['except' => ['login', 'register']]", None, {"login", "register"}),
        ("['only' => 'logout']", {"logout"}, None),
        ('array("except" => array("login"))', None, {"login"}),
        ("['only' => ['show', 'edit'], 'except' => ['edit']]", {"show", "edit"}, {"edit"}),
        ("[]", None, None),
    ],
)
def test_options_array_is_read(options: str, only: set[str] | None, except_: set[str] | None):
    (registration,) = _registered(options)
    assert registration.names == ("auth",)
    assert registration.only == (frozenset(only) if only is not None else None)
    assert registration.except_ == (frozenset(except_) if except_ is not None else None)


@pytest.mark.parametrize(
    "options",
    [
        "$options",  # not known until the app runs
        "['except' => $this->publicMethods]",
        "['except' => ['login', $extra]]",  # one unknown name: the list is not known
        "['except' => ['login', 'regi",  # cut off by the parser's length limit
        "['guard' => 'api']",  # not an option that names methods
        "'throttle'",  # a second middleware name is not how Laravel reads this argument
    ],
)
def test_options_that_cannot_be_read_give_no_fact(options: str):
    """Better no fact than "every method needs a login"."""
    assert _registered(options) == []


def test_options_array_and_a_chained_call_both_count():
    (registration,) = _registered("['except' => ['login']]", chained=("only", "['login', 'me']"))
    assert registration.applies_to("me") is True
    assert registration.applies_to("login") is False
    assert registration.applies_to("other") is False


def test_a_registration_without_options_still_covers_every_method():
    (registration,) = _registered(None)
    assert registration.applies_to("anything") is True


async def test_provider_middleware_group_is_part_of_route_middleware(ctx):
    routes = await _routes(ctx)
    assert "api" in _route(routes, "routes/api.php", "/api/ping").middleware
    assert "web" in _route(routes, "routes/web.php", "/reports").middleware


async def test_parent_constructor_middleware_applies_when_child_has_no_constructor(ctx):
    assert _route(await _routes(ctx), "routes/web.php", "/billing").auth_required is True


async def test_parent_constructor_middleware_skipped_when_child_replaces_constructor(ctx):
    assert _route(await _routes(ctx), "routes/web.php", "/status").auth_required is False


async def test_parent_constructor_middleware_kept_when_child_calls_parent_constructor(ctx):
    route = _route(await _routes(ctx), "routes/web.php", "/invoices")
    assert {"auth", "verified"} <= set(route.middleware)


def _provider_call(target_name: str, args: str, provider_file: str) -> Reference:
    return Reference(
        id=f"{provider_file}:{target_name}", kind=ReferenceKind.CALL, from_symbol_id="map-api", target_name=target_name,
        location=Location(path=provider_file, start_line=68), args_summary=args,
    )


def test_provider_group_is_found_for_an_app_in_a_subdirectory():
    provider = "backend/app/Providers/RouteServiceProvider.php"
    groups = _provider_groups([
        _provider_call("(chain)->namespace", "'App\\Http\\Controllers\\Api'", provider),
        _provider_call("(chain)->group", "base_path('routes/api.php')", provider),
    ])
    assert _provider_group_for("backend/routes/api.php", groups).namespace == "App\\Http\\Controllers\\Api"
    assert _provider_group_for("other-app/routes/api.php", groups).namespace is None


async def test_provider_prefix_is_part_of_the_route_path(ctx):
    routes = await _routes(ctx)
    api_paths = sorted(r.path for r in routes if r.location.path == "routes/api.php")
    assert api_paths == ["/api/ping", "/api/reports"]
    assert _route(routes, "routes/api.php", "/api/ping").group_prefix == "api"


async def test_route_file_without_provider_prefix_keeps_its_paths(ctx):
    routes = await _routes(ctx)
    assert _route(routes, "routes/web.php", "/reports").group_prefix is None
    assert _route(routes, "routes/web.php", "/staff/reports").group_prefix == "staff"


async def test_unauthenticated_mutating_api_route_is_flagged_under_provider_prefix(ctx):
    result = await LaravelAdapter().run(ctx)
    unauth = [f for f in result.findings if f.category == "unauthenticated-mutating-route"]
    assert [(f.location.path, f.location.start_line) for f in unauth] == [("routes/api.php", 4)]
    assert "/api/ping" in unauth[0].title


async def test_sign_in_routes_are_not_reported_as_missing_auth(ctx):
    """A login or register route is open by design. /admin/login and /admin/register are mutating,
    under a guarded path and have no auth middleware, and are still not findings."""
    result = await LaravelAdapter().run(ctx)
    routes = {r.path: r for r in result.routes if r.location.path == "routes/web.php"}
    assert routes["/admin/login"].auth_required is False
    assert routes["/admin/register"].auth_required is False
    titles = [f.title for f in result.findings if f.category == "unauthenticated-mutating-route"]
    assert not [t for t in titles if "/admin/login" in t or "/admin/register" in t]
    assert [t for t in titles if "/api/ping" in t]  # an ordinary open route is still reported


@pytest.mark.parametrize(
    ("path", "handler"),
    [
        ("/api/login", "AuthController@login"),
        ("/api/v1/auth/sign-in", "closure@3"),
        ("/api/register", "App\\Http\\Controllers\\RegisterController::store"),
        ("/api/users", "AuthController@register"),  # named by its handler only
        ("/api/token", "AuthController::authenticate"),
        ("/api/password/email", "ForgotPasswordController@sendResetLinkEmail"),
        ("/api/password/reset", "ResetPasswordController@reset"),
        ("/api/forgot-password", "PasswordController@store"),
        ("/api/reset-password/{token}", "PasswordController@update"),
        ("/admin/sign_up", "closure@9"),
    ],
)
def test_sign_in_routes_are_recognised(path: str, handler: str):
    assert _is_sign_in_route(path, handler) is True


@pytest.mark.parametrize(
    ("path", "handler"),
    [
        ("/api/posts", "PostController@store"),
        ("/api/logout", "AuthController@logout"),
        ("/api/login-history", "AuditController@store"),  # a name that only starts like one
        ("/api/users/{user}/password", "UserController@updatePassword"),
        ("/admin/login-as/{user}", "AdminController@loginAs"),  # signing in as someone else
        ("/api/login/settings", "SettingsController@update"),  # not the last part of the path
        ("/admin/reindex", "?"),
    ],
)
def test_other_routes_are_not_taken_for_sign_in_routes(path: str, handler: str):
    assert _is_sign_in_route(path, handler) is False


@pytest.mark.parametrize(
    ("prefix", "path", "expected"),
    [
        ("api", "/events", "/api/events"),
        ("/api/", "/events", "/api/events"),
        ("api", "/", "/api"),
        ("api/v1", "/users/{user}", "/api/v1/users/{user}"),
        ("", "/events", "/events"),
    ],
)
def test_prefixed_path(prefix: str, path: str, expected: str):
    assert _prefixed_path(prefix, path) == expected
