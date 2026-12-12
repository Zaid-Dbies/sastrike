"""The dashboard's session token and origin checks: another website open in the same browser can reach
127.0.0.1, so every API route needs a token only our own page can read, and every POST needs our origin."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from test_dashboard import BASE_URL, RUN_ID, WS_BASE, _app, _client, _write_finished_run, _ws_url


@pytest.mark.parametrize("path", ["/api/runs", f"/api/runs/{RUN_ID}", f"/api/runs/{RUN_ID}/events"])
def test_read_routes_need_the_token(tmp_path: Path, path: str) -> None:
    app, _ = _app(tmp_path)
    _write_finished_run(tmp_path / "runs")
    bare = TestClient(app, base_url=BASE_URL)
    assert bare.get(path).status_code == 401
    assert bare.get(path, headers={"X-Sastrike-Token": "wrong"}).status_code == 401
    assert _client(app).get(path).status_code == 200


def test_session_route_gives_token_to_same_origin_only(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    c = TestClient(app, base_url=BASE_URL)
    assert c.get("/api/session").json() == {"token": app.state.session_token, "control": False}
    assert c.get("/api/session", headers={"Sec-Fetch-Site": "same-origin"}).status_code == 200
    assert c.get("/api/session", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert c.get("/api/session", headers={"Sec-Fetch-Site": "same-site"}).status_code == 403
    assert c.get("/api/session", headers={"Origin": "https://evil.example"}).status_code == 403


def test_each_app_gets_its_own_long_random_token(tmp_path: Path) -> None:
    a, _ = _app(tmp_path)
    b, _ = _app(tmp_path)
    assert a.state.session_token != b.state.session_token
    assert len(a.state.session_token) >= 32


def test_approval_post_needs_token_and_origin(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    url = f"/api/runs/{RUN_ID}/approvals/a1"
    token = {"X-Sastrike-Token": app.state.session_token}
    c = TestClient(app, base_url=BASE_URL)
    assert c.post(url, json={}).status_code == 401
    assert c.post(url, json={}, headers=token).status_code == 403
    assert c.post(url, json={}, headers={**token, "Origin": "https://evil.example"}).status_code == 403
    # with both, the request reaches the handler (409: this run is not live)
    assert _client(app).post(url, json={}).status_code == 409


@pytest.mark.parametrize("query", ["", "?token=wrong"])
def test_websocket_without_the_token_is_closed(tmp_path: Path, query: str) -> None:
    app, _ = _app(tmp_path)
    _write_finished_run(tmp_path / "runs")
    client = TestClient(app, base_url=BASE_URL)
    with pytest.raises(WebSocketDisconnect) as exc, client.websocket_connect(f"{WS_BASE}/ws/{RUN_ID}{query}") as ws:
        ws.receive_json()
    assert exc.value.code == 1008


def test_websocket_with_the_token_replays(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    _write_finished_run(tmp_path / "runs")
    with _client(app).websocket_connect(_ws_url(app, RUN_ID)) as ws:
        assert ws.receive_json()["type"] == "history"


def test_static_and_index_need_no_token(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    bare = TestClient(app, base_url=BASE_URL)
    assert bare.get("/").status_code == 200
    assert bare.get("/static/style.css").status_code == 200
