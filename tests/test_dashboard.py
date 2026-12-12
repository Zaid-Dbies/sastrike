"""Dashboard REST API + websocket replay of a finished (non-live) run, read straight from disk via
EventBus.replay — no live Run object involved, matching what `sastrike dashboard` does for past runs."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from sastrike.config import load_config
from sastrike.contracts.events import EventKind, StateEvent
from sastrike.dashboard.server import RunRegistry, create_app

RUN_ID = "20260101-000000-abcdef"
# The dashboard only answers to loopback Host headers (TrustedHostMiddleware); TestClient's default
# "testserver" host is rejected like any other foreign host.
BASE_URL = "http://127.0.0.1"
WS_BASE = "ws://127.0.0.1"  # TestClient.websocket_connect joins relative URLs onto ws://testserver


def _write_finished_run(runs_dir: Path, run_id: str = RUN_ID) -> Path:
    run_dir = runs_dir / run_id
    run_dir.mkdir(parents=True)
    manifest = {
        "run_id": run_id,
        "target_root": "/tmp/sample",
        "target_name": "sample",
        "created_at": datetime.now(UTC).isoformat(),
        "status": "completed",
        "budget_usd": 1.0,
        "smoke": True,
        "stacks": [],
        "models": {},
        "phase": None,
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    events = [
        StateEvent(seq=0, run_id=run_id, kind=EventKind.RUN_CREATED, payload={"target": "sample", "budget_usd": 1.0}),
        StateEvent(seq=1, run_id=run_id, kind=EventKind.RUN_STARTED, payload={}),
        StateEvent(seq=2, run_id=run_id, kind=EventKind.RUN_COMPLETED, payload={}),
    ]
    with (run_dir / "events.jsonl").open("w", encoding="utf-8") as fh:
        for e in events:
            fh.write(e.model_dump_json() + "\n")
    return run_dir


def _app(tmp_path: Path):
    cfg, _, _ = load_config()
    registry = RunRegistry(tmp_path / "runs")
    return create_app(cfg, registry, account_path=tmp_path / "account.json"), registry


def _client(app, *, base_url: str = BASE_URL, signed_in: bool = True) -> TestClient:
    """A client that behaves like our own page: it carries the session token and a loopback Origin,
    and (unless `signed_in=False`) a valid session cookie, as after signing in."""
    client = TestClient(
        app, base_url=base_url, headers={"X-Sastrike-Token": app.state.session_token, "Origin": "http://127.0.0.1"}
    )
    if signed_in:
        client.cookies.set("sastrike_session", app.state.sessions.create())
    return client


def _ws_url(app, run_id: str) -> str:
    return f"{WS_BASE}/ws/{run_id}?token={app.state.session_token}"


def test_list_runs_includes_finished_run(tmp_path: Path) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    client = _client(app)

    resp = client.get("/api/runs")
    assert resp.status_code == 200
    ids = [m["run_id"] for m in resp.json()]
    assert RUN_ID in ids


def test_get_run_detail_includes_manifest_and_totals(tmp_path: Path) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    client = _client(app)

    resp = client.get(f"/api/runs/{RUN_ID}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["manifest"]["run_id"] == RUN_ID
    assert "totals" in data


def test_get_run_detail_404_for_unknown_run(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    client = _client(app)
    resp = client.get("/api/runs/does-not-exist")
    assert resp.status_code == 404


def test_get_events_returns_ordered_events(tmp_path: Path) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    client = _client(app)

    resp = client.get(f"/api/runs/{RUN_ID}/events")
    assert resp.status_code == 200
    kinds = [e["kind"] for e in resp.json()]
    assert kinds == ["run.created", "run.started", "run.completed"]


def test_get_events_since_filters_by_seq(tmp_path: Path) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    client = _client(app)

    resp = client.get(f"/api/runs/{RUN_ID}/events", params={"since": 2})
    assert resp.status_code == 200
    kinds = [e["kind"] for e in resp.json()]
    assert kinds == ["run.completed"]


def test_ws_replay_of_finished_run_sends_history_then_end(tmp_path: Path) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    client = _client(app)

    with client.websocket_connect(_ws_url(app, RUN_ID)) as ws:
        first = ws.receive_json()
        assert first["type"] == "history"
        assert len(first["events"]) == 3
        assert first["events"][0]["kind"] == "run.created"

        second = ws.receive_json()
        assert second["type"] == "end"


def test_ws_replay_of_unknown_run_sends_empty_history_then_end(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    client = _client(app)

    with client.websocket_connect(_ws_url(app, "20260101-000000-000000")) as ws:
        first = ws.receive_json()
        assert first == {"type": "history", "events": []}
        second = ws.receive_json()
        assert second["type"] == "end"


def test_index_page_served(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    client = _client(app)
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Sastrike" in resp.text


def test_approvals_endpoint_requires_live_run(tmp_path: Path) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    client = _client(app)
    resp = client.post(f"/api/runs/{RUN_ID}/approvals/a1", json={"decision": "approve"})
    assert resp.status_code == 409


# ---------------------------------------------------------------- project memory


class _LiveBus:
    def __init__(self) -> None:
        self.events: list[tuple] = []

    def emit(self, kind, *, agent=None, **payload) -> None:
        self.events.append((kind, payload))


class _LiveRun:
    """Just enough of orchestrator.run.Run for approvals.apply_decisions + _record_verdicts."""

    def __init__(self, run_dir: Path, kb_dir: Path) -> None:
        from types import SimpleNamespace

        from sastrike.orchestrator.run import RunStatus

        self.run_id = RUN_ID
        self.run_dir = run_dir
        self.bus = _LiveBus()
        self.cfg = SimpleNamespace(
            kb_path=lambda: kb_dir, notifications=SimpleNamespace(macos=False), kb=SimpleNamespace(no_share_suggest=[])
        )
        self.manifest = SimpleNamespace(status=RunStatus.RUNNING, phase=None)
        self.target = SimpleNamespace(name="sample", root=run_dir / "target")
        self.telemetry = SimpleNamespace(totals=lambda: {"by_agent": {}, "by_phase": {}, "total_usd": 0.0, "total_tokens": 0})

    def save(self) -> None:
        pass


def _memory_finding(uid: str, line: int, *, status: str = "validated", kb: dict | None = None):
    from sastrike.contracts.finding import (
        Confidence,
        Engine,
        Finding,
        FindingStatus,
        Location,
        Severity,
        compute_fingerprints,
    )

    snippet = f"line {line}"
    fp, fp_loc = compute_fingerprints(category="xss", cwe="CWE-79", path="app/v.php", symbol=None, snippet=snippet, start_line=line)
    return Finding(
        id=uid, fingerprint=fp, fingerprint_loc=fp_loc, engine=Engine.OPENGREP, rule_id="r", category="xss",
        title=f"xss {uid}", description="d", severity=Severity.MEDIUM, confidence=Confidence.HIGH,
        location=Location(path="app/v.php", start_line=line), snippet=snippet, status=FindingStatus(status),
        run_id=RUN_ID, extra={"kb": kb} if kb else {},
    )


def test_live_approval_post_records_verdict_and_returns_memory(tmp_path: Path) -> None:
    from sastrike.kb.store import ProjectKB, project_kb_path
    from sastrike.orchestrator import approvals

    run_dir = _write_finished_run(tmp_path / "runs")
    (run_dir / "redacted" / "app").mkdir(parents=True)
    (run_dir / "redacted" / "app" / "v.php").write_text("\n".join(f"line {i}" for i in range(1, 30)), encoding="utf-8")
    kb_dir = tmp_path / "kb"
    confirmed_kb = {"state": "confirmed", "decided_at": "2026-09-01T10:00:00+00:00", "note": ""}
    hidden_kb = {"state": "hidden", "decided_at": "2026-09-01T10:00:00+00:00", "note": ""}
    to_decide = _memory_finding("a", 5)
    still_pending = _memory_finding("b", 15, kb=confirmed_kb)
    hidden = _memory_finding("h", 25, status="rejected", kb=hidden_kb)
    with (run_dir / "findings.jsonl").open("w", encoding="utf-8") as fh:
        for f in (to_decide, still_pending, hidden):
            fh.write(f.model_dump_json() + "\n")

    live = _LiveRun(run_dir, kb_dir)
    approval = approvals.request_approval(live)
    app, registry = _app(tmp_path)
    registry.register(live)
    client = _client(app)

    resp = client.post(
        f"/api/runs/{RUN_ID}/approvals/{approval.id}", json={"decisions": {to_decide.fingerprint: "reject"}}
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["pending"] == [still_pending.fingerprint]
    assert body["memory"][still_pending.fingerprint]["state"] == "confirmed"
    assert body["hidden"] == 1

    kb = ProjectKB.open(project_kb_path(kb_dir, "sample", run_dir / "target"))
    verdict = kb.latest(to_decide.fingerprint)
    kb.close()
    assert verdict is not None and verdict.decision == "not_a_bug" and verdict.code_hash is not None

    run_payload = client.get(f"/api/runs/{RUN_ID}").json()
    assert run_payload["memory"] == {"hidden": 1}


def test_run_payload_hidden_count_zero_without_findings(tmp_path: Path) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    assert _client(app).get(f"/api/runs/{RUN_ID}").json()["memory"] == {"hidden": 0}




# ---------------------------------------------------------------- hostile browser / input

BAD_RUN_IDS = ["..", "%2e%2e", "does-not-exist", "20260101-000000-ABCDEF", "20260101-000000-abcdef0", "x" * 22]


def test_dotdot_run_id_cannot_read_parent_manifest(tmp_path: Path) -> None:
    """Regression: /api/runs/%2e%2e returned a manifest planted one level above runs/."""
    (tmp_path / "manifest.json").write_text(json.dumps({"run_id": "planted"}), encoding="utf-8")
    (tmp_path / "runs").mkdir()
    (tmp_path / "events.jsonl").write_text("", encoding="utf-8")
    app, _ = _app(tmp_path)
    client = _client(app)

    resp = client.get("/api/runs/%2e%2e")

    assert resp.status_code == 404
    assert "planted" not in resp.text


@pytest.mark.parametrize("bad", BAD_RUN_IDS)
def test_invalid_run_id_is_404_on_every_http_route(tmp_path: Path, bad: str) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    client = _client(app)

    assert client.get(f"/api/runs/{bad}").status_code == 404
    assert client.get(f"/api/runs/{bad}/events").status_code == 404
    assert client.post(f"/api/runs/{bad}/approvals/a1", json={"all_true_positives": True}).status_code == 404


# A literal ".." is normalized away by the client before it reaches the app; "%2e%2e" is the real probe.
@pytest.mark.parametrize("bad", [b for b in BAD_RUN_IDS if b != ".."])
def test_invalid_run_id_closes_websocket_with_policy_violation(tmp_path: Path, bad: str) -> None:
    app, _ = _app(tmp_path)
    client = _client(app)

    with pytest.raises(WebSocketDisconnect) as exc, client.websocket_connect(_ws_url(app, bad)) as ws:
        ws.receive_json()
    assert exc.value.code == 1008


@pytest.mark.parametrize("host", ["rebind.attacker.example", "testserver", "127.0.0.1.attacker.example"])
def test_foreign_host_header_is_rejected(tmp_path: Path, host: str) -> None:
    """DNS rebinding: a page on attacker.example re-pointed at 127.0.0.1 still sends its own Host."""
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    client = _client(app, base_url=f"http://{host}")

    resp = client.get("/api/runs")

    assert resp.status_code == 400
    assert RUN_ID not in resp.text


@pytest.mark.parametrize("base", ["http://127.0.0.1:8765", "http://localhost:8765", "http://localhost"])
def test_loopback_hosts_are_allowed(tmp_path: Path, base: str) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    assert _client(app, base_url=base).get("/api/runs").status_code == 200


@pytest.mark.parametrize(
    "origin", ["http://evil.example", "http://127.0.0.1.evil.example", "https://localhost:8765", "null"]
)
def test_websocket_foreign_origin_is_rejected(tmp_path: Path, origin: str) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    client = _client(app)

    with (
        pytest.raises(WebSocketDisconnect) as exc,
        client.websocket_connect(_ws_url(app, RUN_ID), headers={"origin": origin}) as ws,
    ):
        ws.receive_json()
    assert exc.value.code == 1008


@pytest.mark.parametrize("origin", ["http://127.0.0.1:8765", "http://localhost:8765", "http://localhost"])
def test_websocket_loopback_origin_is_allowed(tmp_path: Path, origin: str) -> None:
    _write_finished_run(tmp_path / "runs")
    app, _ = _app(tmp_path)
    client = _client(app)

    with client.websocket_connect(_ws_url(app, RUN_ID), headers={"origin": origin}) as ws:
        assert ws.receive_json()["type"] == "history"


# ------------------------------------------------ approvals during --keep-open


async def test_approval_post_succeeds_while_keep_open_and_run_unregisters_after(tmp_path: Path, monkeypatch) -> None:
    """A run that stopped at the approval checkpoint keeps the dashboard open with --keep-open; the user's
    approve click must reach the live run (200), not a 409 "run is not live"."""
    import asyncio
    from types import SimpleNamespace

    import sastrike.cli as cli_mod
    from sastrike.orchestrator import approvals

    cfg, _, _ = load_config()
    registry = RunRegistry(tmp_path / "runs")
    live_run = SimpleNamespace(run_id=RUN_ID)
    registry.register(live_run)
    seen: list = []

    def _fake_apply(run, approval_id, decisions, *, all_true_positives):
        seen.append((run, approval_id, decisions, all_true_positives))
        return SimpleNamespace(pending={}, decisions={}, is_resolved=True, hidden=0, share_suggestions=[])

    monkeypatch.setattr(approvals, "apply_decisions", _fake_apply)

    stopped = asyncio.Event()

    async def _stop():
        stopped.set()

    dashboard = SimpleNamespace(registry=registry, stop=_stop)
    waiter = asyncio.create_task(cli_mod._finish_dashboard(dashboard, RUN_ID, open_browser=False, keep_open=True))
    await asyncio.sleep(0.05)
    assert registry.get_live(RUN_ID) is live_run  # still registered during keep-open

    client = _client(create_app(cfg, registry))
    resp = await asyncio.to_thread(
        client.post, f"/api/runs/{RUN_ID}/approvals/ap-1", json={"all_true_positives": True},
    )
    assert resp.status_code == 200, resp.text
    assert seen and seen[0][0] is live_run

    waiter.cancel()  # Ctrl+C
    await asyncio.wait_for(waiter, timeout=2)
    assert stopped.is_set()
    assert registry.get_live(RUN_ID) is None  # unregistered once keep-open ends


async def test_without_keep_open_the_run_unregisters_immediately(tmp_path: Path) -> None:
    from types import SimpleNamespace

    import sastrike.cli as cli_mod

    registry = RunRegistry(tmp_path / "runs")
    registry.register(SimpleNamespace(run_id=RUN_ID))

    async def _stop():
        pass

    await cli_mod._finish_dashboard(SimpleNamespace(registry=registry, stop=_stop), RUN_ID, open_browser=False, keep_open=False)
    assert registry.get_live(RUN_ID) is None


