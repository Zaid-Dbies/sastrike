"""The routes only `sastrike ui` has: setup, key, upload, create/start/stop/resume a scan; plus the
read routes for findings, coverage and report files that both modes share."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from fake_secrets import OPENAI_STYLE_KEY as GOOD_KEY
from fastapi.testclient import TestClient
from test_dashboard import BASE_URL, RUN_ID, _client, _write_finished_run

from sastrike.config import load_config
from sastrike.dashboard import jobs, keystore, setup_checks, uploads
from sastrike.dashboard.server import RunRegistry, create_app


class FakeManager:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.active_run_id: str | None = None
        self.raise_on: dict[str, Exception] = {}

    def _maybe_raise(self, name: str) -> None:
        if name in self.raise_on:
            raise self.raise_on[name]

    async def create_scan(self, target_path, *, budget_usd, mode, no_audit):
        self.calls.append(("create_scan", Path(target_path), budget_usd, mode, no_audit))
        self._maybe_raise("create_scan")
        return RUN_ID

    def consent_text(self, run_id):
        self._maybe_raise("consent_text")
        return "You are about to send 3 files to api.openai.com"

    async def start(self, run_id, *, budget_usd=None, proceed_over_estimate=False):
        self.calls.append(("start", run_id, budget_usd, proceed_over_estimate))
        self._maybe_raise("start")

    async def resume(self, run_id, *, budget_usd=None):
        self.calls.append(("resume", run_id, budget_usd))
        self._maybe_raise("resume")

    async def stop(self, run_id):
        self.calls.append(("stop", run_id))
        self._maybe_raise("stop")


@pytest.fixture
def env(tmp_path: Path, monkeypatch):
    """A control-mode app whose key file, targets folder and home are all inside tmp_path."""
    monkeypatch.setattr(setup_checks, "engine_states", lambda cfg: [{"name": "bandit", "ok": True, "detail": "1.8", "fix": ""}])
    monkeypatch.setattr(setup_checks, "docker_state", lambda: {"ok": False, "detail": "not running"})
    cfg, _, _ = load_config()
    manager = FakeManager()
    home = tmp_path / "home"
    (home / "code" / "app").mkdir(parents=True)
    app = create_app(
        cfg,
        RunRegistry(tmp_path / "runs"),
        control=True,
        manager=manager,
        account_path=tmp_path / "account.json",
        env_path=tmp_path / ".env",
        targets_dir=tmp_path / "targets",
        home=home,
    )
    return app, manager, tmp_path


def _upload(client, name: str, data: bytes):
    """Uploads the way the page does: the zip is the raw request body, its name is in the address."""
    from urllib.parse import quote

    return client.post(f"/api/uploads?name={quote(name)}", content=data, headers={"Content-Type": "application/zip"})


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


CONTROL_POSTS = [
    ("/api/setup/key", {"key": GOOD_KEY}),
    ("/api/setup/ping", {}),
    ("/api/scans", {"target_path": "x", "budget_usd": 5, "mode": "auto", "no_audit": False}),
    (f"/api/runs/{RUN_ID}/start", {}),
    (f"/api/runs/{RUN_ID}/stop", {}),
    (f"/api/runs/{RUN_ID}/resume", {}),
]


def test_control_routes_absent_when_control_false(tmp_path: Path) -> None:
    cfg, _, _ = load_config()
    app = create_app(cfg, RunRegistry(tmp_path / "runs"), account_path=tmp_path / "account.json")
    c = _client(app)
    for route, body in CONTROL_POSTS:
        assert c.post(route, json=body).status_code in (404, 405), route
    assert c.get("/api/setup").status_code == 404
    assert _upload(c, "a.zip", b"x").status_code in (404, 405)


@pytest.mark.parametrize("route,body", CONTROL_POSTS)
def test_every_control_post_needs_token_origin_and_session(env, route: str, body: dict) -> None:
    app, manager, _ = env
    token = {"X-Sastrike-Token": app.state.session_token}
    bare = TestClient(app, base_url=BASE_URL)
    assert bare.post(route, json=body).status_code == 401
    assert bare.post(route, json=body, headers={**token, "Origin": "https://evil.example"}).status_code == 403
    assert _client(app, signed_in=False).post(route, json=body).status_code == 401
    assert manager.calls == []


def test_upload_needs_token_origin_and_session(env) -> None:
    app, _, tmp_path = env
    data = _zip_bytes({"a.py": b"x"})
    assert _upload(TestClient(app, base_url=BASE_URL), "a.zip", data).status_code == 401
    assert _upload(_client(app, signed_in=False), "a.zip", data).status_code == 401
    assert not (tmp_path / "targets").exists() or list((tmp_path / "targets").iterdir()) == []


def test_setup_reports_state_and_never_returns_the_key(env, monkeypatch) -> None:
    app, _, tmp_path = env
    c = _client(app)
    before = c.get("/api/setup").json()
    assert before["key"] == "missing" and before["ready"] is False
    assert before["engines"][0]["name"] == "bandit" and before["docker"] == {"ok": False, "detail": "not running"}
    assert before["provider"] == "openai" and [p["name"] for p in before["providers"]][:3] == ["openai", "anthropic", "gemini"]
    assert c.post("/api/setup/key", json={"key": GOOD_KEY}).json() == {"key": "env_file", "provider": "openai"}
    after = c.get("/api/setup")
    assert after.json()["key"] == "env_file" and after.json()["ready"] is True
    assert GOOD_KEY not in after.text
    assert (tmp_path / ".env").read_text(encoding="utf-8") == f"OPENAI_API_KEY={GOOD_KEY}\n"


def test_choosing_claude_saves_its_key_and_model_under_their_own_names(env) -> None:
    app, _, tmp_path = env
    c = _client(app)
    resp = c.post("/api/setup/key", json={"key": GOOD_KEY, "provider": "anthropic", "model": "claude-opus-5-5"})
    assert resp.json() == {"key": "env_file", "provider": "anthropic"}
    assert (tmp_path / ".env").read_text(encoding="utf-8") == (
        f"ANTHROPIC_API_KEY={GOOD_KEY}\nSASTRIKE_PROVIDER=anthropic\nSASTRIKE_MODEL=claude-opus-5-5\n"
    )
    state = c.get("/api/setup")
    body = state.json()
    assert body["provider"] == "anthropic" and body["key"] == "env_file" and body["ready"] is True
    assert body["model"] == "claude-opus-5-5" and body["models_in_use"] == ["claude-opus-5-5"]
    assert GOOD_KEY not in state.text
    # the model box emptied: back to the recommended models, and the saved key is reused
    assert c.post("/api/setup/key", json={"key": "", "provider": "anthropic", "model": ""}).status_code == 200
    assert "SASTRIKE_MODEL" not in (tmp_path / ".env").read_text(encoding="utf-8")
    assert c.get("/api/setup").json()["models_in_use"] == ["claude-haiku-5-5", "claude-opus-5-5", "claude-sonnet-5-5"]


def test_switching_provider_needs_that_providers_key(env) -> None:
    app, _, _ = env
    c = _client(app)
    c.post("/api/setup/key", json={"key": GOOD_KEY})
    resp = c.post("/api/setup/key", json={"key": "", "provider": "gemini"})
    assert resp.status_code == 422 and "key" in resp.json()["detail"]
    assert c.get("/api/setup").json()["provider"] == "openai"


@pytest.mark.parametrize(
    "body",
    [
        {"provider": "nope"},
        {"provider": "custom"},  # its address would come from a web form: .env only
        {"provider": "groq"},  # no built-in model list: a model name is required
        {"provider": "anthropic", "model": "x\nOPENAI_BASE_URL=http://evil.example"},
        {"provider": "anthropic", "model": "has space"},
    ],
)
def test_bad_provider_or_model_is_refused_and_nothing_is_written(env, body) -> None:
    app, _, tmp_path = env
    resp = _client(app).post("/api/setup/key", json={"key": GOOD_KEY, **body})
    assert resp.status_code == 422
    assert not (tmp_path / ".env").exists()


def test_a_model_with_no_price_is_flagged_in_setup(env) -> None:
    app, _, _ = env
    c = _client(app)
    c.post("/api/setup/key", json={"key": GOOD_KEY, "provider": "groq", "model": "some/model-70b"})
    body = c.get("/api/setup").json()
    # no price is made up for it, and no scan can be estimated or started until one is typed
    assert body["ready"] is False and "some/model-70b" in body["price_problem"]
    assert body["prices_in_use"] == [{"model": "some/model-70b", "input": None, "output": None, "cached_input": None, "source": "none"}]
    target = _uploaded_target(app)
    new = c.post("/api/scans", json={"target_path": target, "budget_usd": 5, "mode": "full", "no_audit": False})
    assert new.status_code == 409 and "some/model-70b" in new.json()["detail"] and "Setup" in new.json()["detail"]
    start = c.post(f"/api/runs/{RUN_ID}/start", json={"budget_usd": 5})
    assert start.status_code == 409 and "no price" in start.json()["detail"]


def test_an_openrouter_model_shows_its_published_price_in_setup(env) -> None:
    from sastrike.config import PriceEntry
    from sastrike.router import published_prices

    app, manager, _ = env
    published_prices.save("openrouter", {"vendor/main-model": PriceEntry(input=0.034, cached_input=0.009, output=0.46)})
    c = _client(app)
    assert _choose(c).status_code == 200
    state = c.get("/api/setup").json()
    assert state["ready"] is True and state["price_problem"] == "" and state["prices_read"]
    assert state["prices_in_use"] == [
        {"model": "vendor/main-model", "input": 0.034, "output": 0.46, "cached_input": 0.009, "source": "published"}
    ]
    new = c.post("/api/scans", json={"target_path": _uploaded_target(app), "budget_usd": 5, "mode": "full", "no_audit": False})
    assert new.status_code == 200 and manager.calls[-1][0] == "create_scan"


def test_provider_set_in_the_shell_cannot_be_changed_from_the_web(env, monkeypatch) -> None:
    app, _, tmp_path = env
    monkeypatch.setenv("SASTRIKE_PROVIDER", "anthropic")
    resp = _client(app).post("/api/setup/key", json={"key": GOOD_KEY, "provider": "gemini"})
    assert resp.status_code == 409 and "SASTRIKE_PROVIDER" in resp.json()["detail"]
    assert not (tmp_path / ".env").exists()


def test_a_refused_request_leaves_an_existing_file_exactly_as_it_was(env) -> None:
    app, _, tmp_path = env
    (tmp_path / ".env").write_text("OPENAI_API_KEY=keep-this-one-please-0000\nOTHER=1\n", encoding="utf-8")
    resp = _client(app).post("/api/setup/key", json={"key": GOOD_KEY, "provider": "anthropic", "model": "bad model"})
    assert resp.status_code == 422
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "OPENAI_API_KEY=keep-this-one-please-0000\nOTHER=1\n"


def test_someone_on_the_custom_provider_can_still_save_a_key_and_model(env) -> None:
    app, _, tmp_path = env
    (tmp_path / ".env").write_text("SASTRIKE_PROVIDER=custom\nSASTRIKE_MODEL=m1\nOPENAI_BASE_URL=http://localhost:11434/v1\n", encoding="utf-8")
    c = _client(app)
    assert c.get("/api/setup").json()["provider"] == "custom"
    resp = c.post("/api/setup/key", json={"key": GOOD_KEY, "provider": "custom", "model": "m2"})
    assert resp.status_code == 200
    text = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "SASTRIKE_MODEL=m2" in text and "OPENAI_BASE_URL=http://localhost:11434/v1" in text


def test_model_set_in_the_shell_cannot_be_changed_from_the_web(env, monkeypatch) -> None:
    app, _, tmp_path = env
    monkeypatch.setenv("SASTRIKE_MODEL", "gpt-5.5")
    c = _client(app)
    assert c.get("/api/setup").json()["model_locked"] is True
    resp = c.post("/api/setup/key", json={"key": GOOD_KEY, "provider": "anthropic", "model": "claude-opus-5-5"})
    assert resp.status_code == 409 and "SASTRIKE_MODEL" in resp.json()["detail"]
    assert not (tmp_path / ".env").exists()


def test_an_unknown_provider_name_in_env_is_pointed_out_in_setup(env) -> None:
    app, _, tmp_path = env
    (tmp_path / ".env").write_text("SASTRIKE_PROVIDER=nonsense\n", encoding="utf-8")
    body = _client(app).get("/api/setup").json()
    assert body["provider"] == "openai" and "nonsense" in body["provider_note"]


def test_a_scan_cannot_start_while_the_provider_still_needs_a_model(env) -> None:
    app, _, tmp_path = env
    (tmp_path / ".env").write_text(f"SASTRIKE_PROVIDER=groq\nGROQ_API_KEY={GOOD_KEY}\n", encoding="utf-8")
    resp = _client(app).post("/api/runs/20260101-000000-abcdef/start", json={})
    assert resp.status_code == 409 and "model name" in resp.json()["detail"]


def test_save_key_rejects_newline_injection_with_422(env) -> None:
    app, _, tmp_path = env
    resp = _client(app).post("/api/setup/key", json={"key": GOOD_KEY + "\nOPENAI_BASE_URL=http://evil.example"})
    assert resp.status_code == 422
    assert not (tmp_path / ".env").exists()
    assert GOOD_KEY not in resp.text


def test_save_key_409_when_shell_sets_it(env, monkeypatch) -> None:
    app, _, tmp_path = env
    monkeypatch.setenv("OPENAI_API_KEY", "set-in-the-shell")
    resp = _client(app).post("/api/setup/key", json={"key": GOOD_KEY})
    assert resp.status_code == 409 and "shell" in resp.json()["detail"]
    assert not (tmp_path / ".env").exists()


def test_ping_reports_result(env, monkeypatch) -> None:
    app, _, _ = env

    async def fake_ping():
        return {"ok": False, "detail": "the provider rejected the key"}

    monkeypatch.setattr(setup_checks, "ping_model", fake_ping)
    assert _client(app).post("/api/setup/ping").json() == {"ok": False, "detail": "the provider rejected the key"}


def test_upload_roundtrip_returns_target_under_targets_dir(env) -> None:
    app, _, tmp_path = env
    resp = _upload(_client(app), "My App.zip", _zip_bytes({"a.py": b"x", "b/c.py": b"yy"}))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    target = Path(body["target_path"])
    assert target.parent == tmp_path / "targets" and target.name.startswith("my-app-")
    assert body["files"] == 2 and body["bytes"] == 3 and body["name"] == target.name
    assert (target / "b" / "c.py").read_bytes() == b"yy"
    assert not list(tmp_path.glob("**/*.upload"))  # the temporary copy of the zip is gone


def test_upload_unsafe_zip_is_422_with_reason(env) -> None:
    app, _, tmp_path = env
    resp = _upload(_client(app), "x.zip", _zip_bytes({"../evil.py": b"x"}))
    assert resp.status_code == 422 and "outside" in resp.json()["detail"]
    assert list((tmp_path / "targets").iterdir()) == []


def test_upload_that_is_not_a_zip_is_422(env) -> None:
    app, _, _ = env
    assert _upload(_client(app), "x.zip", b"plain text").status_code == 422


def test_upload_over_limit_is_413_and_leaves_nothing(env, monkeypatch) -> None:
    app, _, tmp_path = env
    monkeypatch.setattr(uploads, "MAX_ZIP_BYTES", 100)
    resp = _upload(_client(app), "x.zip", b"\0" * 5000)
    assert resp.status_code == 413
    assert not (tmp_path / "targets").exists() or list((tmp_path / "targets").iterdir()) == []
    assert not list(tmp_path.glob("**/*.upload"))


def _uploaded_target(app) -> str:
    return _upload(_client(app), "a.zip", _zip_bytes({"a.py": b"x"})).json()["target_path"]


def test_create_scan_from_an_upload(env) -> None:
    app, manager, _ = env
    target = _uploaded_target(app)
    resp = _client(app).post("/api/scans", json={"target_path": target, "budget_usd": 7.5, "mode": "full", "no_audit": True})
    assert resp.status_code == 200 and resp.json() == {"run_id": RUN_ID}
    assert manager.calls == [("create_scan", Path(target), 7.5, "full", True)]


def test_create_scan_from_a_folder_in_home(env) -> None:
    app, manager, tmp_path = env
    folder = tmp_path / "home" / "code" / "app"
    resp = _client(app).post("/api/scans", json={"target_path": str(folder), "budget_usd": None, "mode": "auto", "no_audit": False})
    assert resp.status_code == 200
    assert manager.calls == [("create_scan", folder.resolve(), None, "auto", False)]


@pytest.mark.parametrize("budget", [0, -1, "nan", 1e9, "ten", 1000.01])
def test_bad_budget_is_422_and_creates_no_run(env, budget) -> None:
    app, manager, _ = env
    target = _uploaded_target(app)
    raw = json.dumps({"target_path": target, "budget_usd": "X", "mode": "auto", "no_audit": False})
    raw = raw.replace('"X"', "NaN" if budget == "nan" else json.dumps(budget))
    resp = _client(app).post("/api/scans", content=raw, headers={"Content-Type": "application/json"})
    assert resp.status_code == 422
    assert manager.calls == []


@pytest.mark.parametrize("budget", [0, -5, 5000])
def test_bad_budget_on_start_and_resume_is_422(env, budget) -> None:
    app, manager, _ = env
    assert _client(app).post(f"/api/runs/{RUN_ID}/start", json={"budget_usd": budget}).status_code == 422
    assert _client(app).post(f"/api/runs/{RUN_ID}/resume", json={"budget_usd": budget}).status_code == 422
    assert manager.calls == []


def test_scan_target_outside_home_or_targets_is_422(env) -> None:
    app, manager, tmp_path = env
    outside = tmp_path / "outside"
    outside.mkdir()
    for bad in [str(outside), "/etc", str(tmp_path / "home"), str(tmp_path / "targets"), "", str(tmp_path / "runs")]:
        resp = _client(app).post("/api/scans", json={"target_path": bad, "budget_usd": 5, "mode": "auto", "no_audit": False})
        assert resp.status_code == 422, bad
    assert manager.calls == []


def test_scan_mode_must_be_auto_or_full(env) -> None:
    app, manager, _ = env
    target = _uploaded_target(app)
    resp = _client(app).post("/api/scans", json={"target_path": target, "budget_usd": 5, "mode": "incremental", "no_audit": False})
    assert resp.status_code == 422 and manager.calls == []


def test_start_needs_a_key_then_passes_options(env) -> None:
    app, manager, tmp_path = env
    c = _client(app)
    resp = c.post(f"/api/runs/{RUN_ID}/start", json={})
    assert resp.status_code == 409 and "key" in resp.json()["detail"].lower()
    assert manager.calls == []
    keystore.save_api_key(GOOD_KEY, tmp_path / ".env")
    assert c.post(f"/api/runs/{RUN_ID}/start", json={"budget_usd": 12, "proceed_over_estimate": True}).json() == {"ok": True}
    assert manager.calls == [("start", RUN_ID, 12.0, True)]


def test_start_409_when_busy_names_the_active_run(env) -> None:
    app, manager, tmp_path = env
    keystore.save_api_key(GOOD_KEY, tmp_path / ".env")
    manager.raise_on["start"] = jobs.ScanBusyError("20260101-000000-111111")
    resp = _client(app).post(f"/api/runs/{RUN_ID}/start", json={})
    assert resp.status_code == 409 and resp.json()["active_run_id"] == "20260101-000000-111111"


def test_stop_and_resume_map_state_errors_to_409(env) -> None:
    app, manager, tmp_path = env
    keystore.save_api_key(GOOD_KEY, tmp_path / ".env")
    c = _client(app)
    assert c.post(f"/api/runs/{RUN_ID}/stop").json() == {"ok": True}
    assert c.post(f"/api/runs/{RUN_ID}/resume", json={"budget_usd": 20}).json() == {"ok": True}
    assert manager.calls == [("stop", RUN_ID), ("resume", RUN_ID, 20.0)]
    manager.raise_on["stop"] = jobs.ScanStateError("that scan is not running")
    resp = c.post(f"/api/runs/{RUN_ID}/stop")
    assert resp.status_code == 409 and resp.json()["detail"] == "that scan is not running"


def test_bad_run_id_on_control_routes_is_404(env) -> None:
    app, manager, _ = env
    c = _client(app)
    for suffix in ("start", "stop", "resume"):
        assert c.post(f"/api/runs/not-a-run/{suffix}", json={}).status_code == 404
    assert c.get("/api/runs/not-a-run/consent").status_code == 404
    assert manager.calls == []


def test_consent_route_returns_text(env) -> None:
    app, _, _ = env
    assert "api.openai.com" in _client(app).get(f"/api/runs/{RUN_ID}/consent").json()["text"]


# ----------------------------------------------------------------- read routes shared by both modes


def _finding(fid: str, severity: str, path: str, status: str) -> dict:
    return {"id": fid, "severity": severity, "status": status, "title": f"t-{fid}", "location": {"path": path, "start_line": 1}}


def test_findings_route_returns_last_state_per_id_sorted_by_severity(env) -> None:
    app, _, tmp_path = env
    run_dir = _write_finished_run(tmp_path / "runs")
    lines = [
        _finding("a", "low", "z.php", "candidate"),
        _finding("b", "critical", "b.php", "validated"),
        _finding("a", "low", "z.php", "approved"),
        _finding("c", "high", "a.php", "validated"),
    ]
    (run_dir / "findings.jsonl").write_text("\n".join(json.dumps(x) for x in lines) + "\nnot json\n", encoding="utf-8")
    body = _client(app).get(f"/api/runs/{RUN_ID}/findings").json()
    assert [f["id"] for f in body] == ["b", "c", "a"]
    assert body[2]["status"] == "approved"


def test_findings_route_empty_list_when_no_file(env) -> None:
    app, _, tmp_path = env
    _write_finished_run(tmp_path / "runs")
    assert _client(app).get(f"/api/runs/{RUN_ID}/findings").json() == []


def test_coverage_route_without_an_index_says_so(env) -> None:
    app, _, tmp_path = env
    _write_finished_run(tmp_path / "runs")
    assert _client(app).get(f"/api/runs/{RUN_ID}/coverage").json() == {"available": False, "counts": {}, "not_analyzed": []}


def test_files_route_allows_only_the_fixed_names(env) -> None:
    app, _, tmp_path = env
    run_dir = _write_finished_run(tmp_path / "runs")
    (run_dir / "FINDINGS-INVENTORY.md").write_text("# report", encoding="utf-8")
    (run_dir / "spend.jsonl").write_text("{}", encoding="utf-8")
    c = _client(app)
    ok = c.get(f"/api/runs/{RUN_ID}/files/FINDINGS-INVENTORY.md")
    assert ok.status_code == 200 and ok.text == "# report" and "attachment" in ok.headers["content-disposition"]
    assert c.get(f"/api/runs/{RUN_ID}/files/findings.sarif").status_code == 404  # allowed name, not written yet
    for name in ["manifest.json", "spend.jsonl", "..%2Fmanifest.json", "%2e%2e%2fmanifest.json", "run.lock"]:
        assert c.get(f"/api/runs/{RUN_ID}/files/{name}").status_code == 404, name


def test_runs_list_marks_locked_by_other_and_active(env) -> None:
    import os

    app, manager, tmp_path = env
    run_dir = _write_finished_run(tmp_path / "runs")
    c = _client(app)
    row = c.get("/api/runs").json()[0]
    assert row["locked_by_other"] is False and row["active"] is False
    (run_dir / "run.lock").write_text(json.dumps({"pid": os.getppid(), "started_at": "x"}), encoding="utf-8")
    manager.active_run_id = RUN_ID
    row = c.get("/api/runs").json()[0]
    assert row["locked_by_other"] is True and row["active"] is True


def test_no_response_or_log_contains_the_saved_key(env, caplog) -> None:
    app, _, _ = env
    c = _client(app)
    with caplog.at_level("DEBUG"):
        texts = [
            c.post("/api/setup/key", json={"key": GOOD_KEY}).text,
            c.get("/api/setup").text,
            c.get("/api/session").text,
            c.get("/api/runs").text,
            c.post("/api/setup/key", json={"key": GOOD_KEY + " extra words"}).text,
        ]
    assert all(GOOD_KEY not in t for t in texts)
    assert GOOD_KEY not in caplog.text


def test_a_malformed_request_is_never_echoed_back(env) -> None:
    """A validation error must not repeat what was sent: it could be a key or a password."""
    app, _, _ = env
    secret = "do-not-echo-" + GOOD_KEY
    resp = _client(app).post("/api/setup/key", json={"key": {"nested": secret}})
    assert resp.status_code == 422 and secret not in resp.text
    resp = _client(app, signed_in=False).post("/api/account/login", json={"username": 5, "password": [secret]})
    assert resp.status_code == 422 and secret not in resp.text


def test_events_of_a_reloaded_live_run_include_what_happened_before_the_reload(tmp_path: Path) -> None:
    """After a server restart a paused run is reloaded so it can be reviewed. Its event list (and so the
    open approval the Review screen looks for) must still include everything already on disk."""
    from sastrike.contracts.events import EventKind
    from sastrike.contracts.index import ScanMode
    from sastrike.orchestrator.run import Run
    from sastrike.target.loader import load_target

    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    fixture = Path(__file__).parent / "fixtures" / "sample-polyglot"
    run = Run.create(load_target(fixture), cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=1.0, mode=ScanMode.FULL)
    run.bus.emit(EventKind.APPROVAL_REQUESTED, approval_id="approval-1")
    reloaded = Run.load(run.run_id, cfg, models_cfg, settings)
    registry = RunRegistry(tmp_path / "runs")
    registry.register(reloaded)
    reloaded.bus.emit(EventKind.RUN_RESUMED)
    app = create_app(cfg, registry, account_path=tmp_path / "account.json")

    kinds = [e["kind"] for e in _client(app).get(f"/api/runs/{run.run_id}/events").json()]
    assert kinds == ["run.created", "approval.requested", "run.resumed"]

    with _client(app).websocket_connect(f"ws://127.0.0.1/ws/{run.run_id}?token={app.state.session_token}") as ws:
        history = ws.receive_json()
        assert history["type"] == "history"
        assert [e["kind"] for e in history["events"]] == ["run.created", "approval.requested", "run.resumed"]


def test_approval_route_lists_what_is_still_waiting_by_fingerprint(env) -> None:
    """Several finding records can share one fingerprint; decisions are made per fingerprint. The Review
    screen asks this route what is still open instead of guessing from finding statuses."""
    app, _, tmp_path = env
    run_dir = _write_finished_run(tmp_path / "runs")
    c = _client(app)
    assert c.get(f"/api/runs/{RUN_ID}/approval").json() == {"approval_id": None, "remaining": [], "resolved": True}
    approval = {
        "id": "approval-1",
        "kind": "audit",
        "run_id": RUN_ID,
        "pending": {
            fp: {"fingerprint": fp, "verdict": "true_positive", "severity": "high", "title": "t"} for fp in ("fp-a", "fp-b", "fp-c")
        },
        "decisions": {"fp-b": "reject"},
    }
    (run_dir / "approvals.json").write_text(json.dumps(approval), encoding="utf-8")
    assert c.get(f"/api/runs/{RUN_ID}/approval").json() == {
        "approval_id": "approval-1", "remaining": ["fp-a", "fp-c"], "resolved": False,
    }
    approval["decisions"] = {"fp-a": "approve", "fp-b": "reject", "fp-c": "approve"}
    (run_dir / "approvals.json").write_text(json.dumps(approval), encoding="utf-8")
    assert c.get(f"/api/runs/{RUN_ID}/approval").json() == {"approval_id": "approval-1", "remaining": [], "resolved": True}
    assert c.get("/api/runs/not-a-run/approval").status_code == 404


# ------------------------------------------------------- your own price, and the Auditor's own model


def _choose(client, **extra):
    body = {"key": GOOD_KEY, "provider": "openrouter", "model": "vendor/main-model", **extra}
    return client.post("/api/setup/key", json=body)


def test_a_price_typed_in_setup_is_saved_and_replaces_the_rough_one(env) -> None:
    app, _, tmp_path = env
    c = _client(app)
    assert "vendor/main-model" in (_choose(c).json() and c.get("/api/setup").json()["price_note"])

    resp = _choose(c, price={"input": 0.4, "output": 1.6, "cached_input": 0.1})
    assert resp.status_code == 200, resp.text
    saved = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "SASTRIKE_PRICE_INPUT=0.4\n" in saved and "SASTRIKE_PRICE_OUTPUT=1.6\n" in saved and "SASTRIKE_PRICE_CACHED_INPUT=0.1\n" in saved
    state = c.get("/api/setup").json()
    assert state["price_note"] == ""
    assert state["price"] == {"input": 0.4, "output": 1.6, "cached_input": 0.1}
    assert state["prices_in_use"] == [
        {"model": "vendor/main-model", "input": 0.4, "output": 1.6, "cached_input": 0.1, "source": "yours"}
    ]


def test_a_scan_that_skips_the_audit_is_not_refused_over_the_auditor_price(env) -> None:
    from sastrike.config import PriceEntry
    from sastrike.router import published_prices

    app, _, _ = env
    published_prices.save("openrouter", {"vendor/main-model": PriceEntry(input=0.034, cached_input=0.009, output=0.46)})
    c = _client(app)
    assert _choose(c, auditor_model="vendor/audit-model").status_code == 200
    body = {"target_path": _uploaded_target(app), "budget_usd": 5, "mode": "full", "no_audit": False}

    with_audit = c.post("/api/scans", json=body)
    assert with_audit.status_code == 409 and "SASTRIKE_AUDITOR_PRICE_INPUT" in with_audit.json()["detail"]
    assert c.post("/api/scans", json={**body, "no_audit": True}).status_code == 200


def test_setup_says_when_the_price_list_could_not_be_read(env) -> None:
    app, _, _ = env
    c = _client(app)
    assert _choose(c).status_code == 200  # no network in tests: OpenRouter's list cannot be read
    problem = c.get("/api/setup").json()["price_problem"]
    assert "vendor/main-model" in problem and "OpenRouter's price list could not be read" in problem


def test_every_estimate_reads_the_price_list_again(env, monkeypatch) -> None:
    from sastrike.router import published_prices

    reads: list[str] = []

    async def listing(url: str) -> dict:
        reads.append(url)
        cents = len(reads)  # a different price at every read
        return {"data": [{"id": "vendor/main-model", "pricing": {"prompt": f"0.00000{cents}", "completion": "0.000009"}}]}

    monkeypatch.setattr(published_prices, "fetch_json", listing)
    app, _, _ = env
    c = _client(app)
    assert _choose(c).status_code == 200
    c.get("/api/setup")
    c.get("/api/setup")
    assert len(reads) == 1  # looking at Setup does not read it again the same day

    body = {"target_path": _uploaded_target(app), "budget_usd": 5, "mode": "full", "no_audit": False}
    assert c.post("/api/scans", json=body).status_code == 200
    assert c.post("/api/scans", json=body).status_code == 200

    assert len(reads) == 3  # one read per estimate
    assert c.get("/api/setup").json()["prices_in_use"][0]["input"] == 3.0  # the price of the last read


def test_saving_again_with_the_price_boxes_empty_removes_the_price(env) -> None:
    app, _, tmp_path = env
    c = _client(app)
    _choose(c, price={"input": 0.4, "output": 1.6})
    assert _choose(c, price=None).status_code == 200
    assert "SASTRIKE_PRICE" not in (tmp_path / ".env").read_text(encoding="utf-8")
    state = c.get("/api/setup").json()
    assert state["price"] is None and state["prices_in_use"][0]["source"] == "none"


def test_the_auditor_gets_its_own_model_and_price(env) -> None:
    app, _, tmp_path = env
    c = _client(app)
    resp = _choose(c, auditor_model="vendor/audit-model", auditor_price={"input": 2, "output": 8})
    assert resp.status_code == 200, resp.text
    saved = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "SASTRIKE_AUDITOR_MODEL=vendor/audit-model\n" in saved and "SASTRIKE_AUDITOR_PRICE_OUTPUT=8\n" in saved
    state = c.get("/api/setup").json()
    assert state["auditor_model"] == "vendor/audit-model"
    assert state["auditor_price"] == {"input": 2.0, "output": 8.0, "cached_input": None}
    assert state["models_in_use"] == ["vendor/audit-model", "vendor/main-model"]
    by_model = {row["model"]: row["source"] for row in state["prices_in_use"]}
    assert by_model == {"vendor/audit-model": "yours", "vendor/main-model": "none"}
    # emptied again: the Auditor goes back to the model of the other steps
    assert _choose(c, auditor_model="").status_code == 200
    assert "SASTRIKE_AUDITOR" not in (tmp_path / ".env").read_text(encoding="utf-8")
    assert c.get("/api/setup").json()["auditor_model"] == ""


def test_prices_shown_in_setup_say_where_they_come_from(env) -> None:
    app, _, _ = env
    c = _client(app)
    c.post("/api/setup/key", json={"key": GOOD_KEY, "provider": "anthropic", "model": ""})
    rows = c.get("/api/setup").json()["prices_in_use"]
    assert {row["source"] for row in rows} == {"list"}
    opus = next(row for row in rows if row["model"] == "claude-opus-5-5")
    assert (opus["input"], opus["output"]) == (4.0, 20.0)


@pytest.mark.parametrize(
    "extra",
    [
        {"price": {"input": 0.4}},  # half a price
        {"price": {"output": 1.6}},
        {"price": {"input": -1, "output": 1.6}},
        {"price": {"input": 0.4, "output": 1e9}},
        {"price": {"input": 0.4, "output": 1.6, "cached_input": -2}},
        {"auditor_price": {"input": 1, "output": 2}},  # a price for an Auditor model that is not named
        {"auditor_model": "has space"},
        {"auditor_model": "x\nOPENAI_BASE_URL=http://evil.example"},
    ],
)
def test_a_bad_price_or_auditor_model_is_refused_and_nothing_is_written(env, extra) -> None:
    app, _, tmp_path = env
    resp = _choose(_client(app), **extra)
    assert resp.status_code == 422, resp.text
    assert not (tmp_path / ".env").exists()


def test_a_price_needs_the_model_it_is_for(env) -> None:
    app, _, tmp_path = env
    resp = _client(app).post(
        "/api/setup/key", json={"key": GOOD_KEY, "provider": "anthropic", "model": "", "price": {"input": 1, "output": 2}}
    )
    assert resp.status_code == 422 and "model" in resp.json()["detail"]
    assert not (tmp_path / ".env").exists()


def test_saving_only_a_key_leaves_prices_and_the_auditor_model_alone(env) -> None:
    app, _, tmp_path = env
    c = _client(app)
    _choose(c, price={"input": 0.4, "output": 1.6}, auditor_model="vendor/audit-model")
    assert c.post("/api/setup/key", json={"key": GOOD_KEY}).status_code == 200
    saved = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "SASTRIKE_PRICE_INPUT=0.4" in saved and "SASTRIKE_AUDITOR_MODEL=vendor/audit-model" in saved

