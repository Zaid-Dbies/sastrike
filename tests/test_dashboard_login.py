"""Sign-in over HTTP: create the account once, then a session cookie is needed for every API route."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from test_dashboard import BASE_URL, RUN_ID, WS_BASE, _client, _write_finished_run

from sastrike.config import load_config
from sastrike.dashboard import account as acct
from sastrike.dashboard.server import RunRegistry, create_app

USER = "tester"
PASSWORD = "correct horse battery"
SETUP_CODE = "code-printed-in-the-terminal"
CREDS = {"username": USER, "password": PASSWORD, "setup_code": SETUP_CODE}


def _app(tmp_path: Path, *, control: bool = True):
    cfg, _, _ = load_config()
    return create_app(
        cfg, RunRegistry(tmp_path / "runs"), control=control, account_path=tmp_path / "account.json", setup_code=SETUP_CODE
    )


def _anon(app) -> TestClient:
    """Our own page before signing in: token and origin, no session cookie."""
    return _client(app, signed_in=False)


def test_no_account_api_is_401_and_account_route_says_not_exists(tmp_path: Path) -> None:
    app = _app(tmp_path)
    c = _anon(app)
    assert c.get("/api/account").json() == {"exists": False, "signed_in": False}
    assert c.get("/api/runs").status_code == 401


def test_account_route_needs_no_token_and_never_names_the_user(tmp_path: Path) -> None:
    app = _app(tmp_path)
    acct.register(USER, PASSWORD, tmp_path / "account.json")
    resp = TestClient(app, base_url=BASE_URL).get("/api/account")
    assert resp.json() == {"exists": True, "signed_in": False}
    assert USER not in resp.text


def test_register_sets_httponly_samesite_strict_cookie_and_then_api_works(tmp_path: Path) -> None:
    app = _app(tmp_path)
    c = _anon(app)
    resp = c.post("/api/account/register", json=CREDS)
    assert resp.status_code == 201
    cookie = resp.headers["set-cookie"].lower()
    assert cookie.startswith("sastrike_session=")
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie and "max-age=43200" in cookie
    assert "secure" not in cookie.replace("samesite", "")
    assert c.get("/api/runs").status_code == 200
    assert c.get("/api/account").json() == {"exists": True, "signed_in": True}


def test_second_register_is_409(tmp_path: Path) -> None:
    app = _app(tmp_path)
    assert _anon(app).post("/api/account/register", json=CREDS).status_code == 201
    resp = _anon(app).post("/api/account/register", json={"username": "intruder", "password": "another long one", "setup_code": SETUP_CODE})
    assert resp.status_code == 409
    assert acct.verify(USER, PASSWORD, tmp_path / "account.json")


@pytest.mark.parametrize("body", [{"username": "ab", "password": PASSWORD, "setup_code": SETUP_CODE}, {"username": USER, "password": "short", "setup_code": SETUP_CODE}])
def test_register_with_bad_input_is_422_and_creates_nothing(tmp_path: Path, body: dict) -> None:
    app = _app(tmp_path)
    assert _anon(app).post("/api/account/register", json=body).status_code == 422
    assert not acct.exists(tmp_path / "account.json")


def test_login_right_password_signs_in(tmp_path: Path) -> None:
    app = _app(tmp_path)
    acct.register(USER, PASSWORD, tmp_path / "account.json")
    c = _anon(app)
    assert c.get("/api/runs").status_code == 401
    assert c.post("/api/account/login", json=CREDS).status_code == 200
    assert c.get("/api/runs").status_code == 200


def test_login_wrong_password_is_401_same_message_as_wrong_user(tmp_path: Path) -> None:
    app = _app(tmp_path)
    acct.register(USER, PASSWORD, tmp_path / "account.json")
    c = _anon(app)
    wrong_pw = c.post("/api/account/login", json={"username": USER, "password": "not the password"})
    wrong_user = c.post("/api/account/login", json={"username": "nobody", "password": PASSWORD})
    assert wrong_pw.status_code == wrong_user.status_code == 401
    assert wrong_pw.json() == wrong_user.json() == {"detail": "wrong username or password"}
    assert "set-cookie" not in wrong_pw.headers
    assert c.get("/api/runs").status_code == 401


def test_login_throttled_after_5_failures_is_429_even_for_the_right_password(tmp_path: Path) -> None:
    app = _app(tmp_path)
    acct.register(USER, PASSWORD, tmp_path / "account.json")
    c = _anon(app)
    for _ in range(5):
        assert c.post("/api/account/login", json={"username": USER, "password": "wrong password"}).status_code == 401
    assert c.post("/api/account/login", json=CREDS).status_code == 429


def test_logout_drops_the_session(tmp_path: Path) -> None:
    app = _app(tmp_path)
    c = _anon(app)
    c.post("/api/account/register", json=CREDS)
    assert c.post("/api/account/logout").status_code == 200
    assert c.get("/api/runs").status_code == 401


@pytest.mark.parametrize("route", ["/api/account/register", "/api/account/login", "/api/account/logout"])
def test_account_posts_need_token_and_same_origin(tmp_path: Path, route: str) -> None:
    app = _app(tmp_path)
    token = {"X-Sastrike-Token": app.state.session_token}
    bare = TestClient(app, base_url=BASE_URL)
    assert bare.post(route, json=CREDS).status_code == 401
    assert bare.post(route, json=CREDS, headers=token).status_code == 403
    assert bare.post(route, json=CREDS, headers={**token, "Origin": "https://evil.example"}).status_code == 403
    assert not acct.exists(tmp_path / "account.json")


def test_websocket_without_session_cookie_is_closed(tmp_path: Path) -> None:
    app = _app(tmp_path)
    acct.register(USER, PASSWORD, tmp_path / "account.json")
    _write_finished_run(tmp_path / "runs")
    url = f"{WS_BASE}/ws/{RUN_ID}?token={app.state.session_token}"
    with pytest.raises(WebSocketDisconnect) as exc, _anon(app).websocket_connect(url) as ws:
        ws.receive_json()
    assert exc.value.code == 1008
    signed_in = _anon(app)
    signed_in.post("/api/account/login", json=CREDS)
    with signed_in.websocket_connect(url) as ws:
        assert ws.receive_json()["type"] == "history"


def test_embedded_mode_without_account_needs_no_session_but_with_account_does(tmp_path: Path) -> None:
    app = _app(tmp_path, control=False)
    c = _anon(app)
    assert c.get("/api/runs").status_code == 200
    acct.register(USER, PASSWORD, tmp_path / "account.json")
    assert c.get("/api/runs").status_code == 401
    assert c.post("/api/account/login", json=CREDS).status_code == 200
    assert c.get("/api/runs").status_code == 200


def test_register_is_refused_in_embedded_mode(tmp_path: Path) -> None:
    """Only `sastrike ui` creates the account; a dashboard embedded in a scan never does."""
    app = _app(tmp_path, control=False)
    assert _anon(app).post("/api/account/register", json=CREDS).status_code == 404
    assert not acct.exists(tmp_path / "account.json")


def test_password_never_appears_in_any_response_or_log(tmp_path: Path, caplog) -> None:
    app = _app(tmp_path)
    c = _anon(app)
    with caplog.at_level("DEBUG"):
        bodies = [
            c.post("/api/account/register", json=CREDS).text,
            c.post("/api/account/login", json=CREDS).text,
            c.post("/api/account/login", json={"username": USER, "password": PASSWORD + "x"}).text,
            c.get("/api/account").text,
        ]
    assert all(PASSWORD not in body for body in bodies)
    assert PASSWORD not in caplog.text
