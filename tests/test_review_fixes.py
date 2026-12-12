"""Regression tests for the findings of the pre-release security review of the web UI."""

from __future__ import annotations

import io
import json
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_dashboard import BASE_URL, _client

from sastrike.config import load_config
from sastrike.dashboard import account as acct
from sastrike.dashboard import uploads
from sastrike.dashboard.server import RunRegistry, create_app

PASSWORD = "correct horse battery"


def _control_app(tmp_path: Path, **kwargs):
    cfg, _, _ = load_config()
    return create_app(
        cfg,
        RunRegistry(tmp_path / "runs"),
        control=True,
        account_path=tmp_path / "account.json",
        env_path=tmp_path / ".env",
        targets_dir=tmp_path / "targets",
        home=tmp_path / "home",
        **kwargs,
    )


# ---------------------------------------------------------------- 1. parallel password guessing


def test_throttle_counts_an_attempt_before_the_password_is_checked() -> None:
    """Guesses sent at the same moment must not all slip past the limit while the first is still hashing."""
    throttle = acct.LoginThrottle(clock=lambda: 0.0)
    assert [throttle.start_attempt() for _ in range(7)] == [True] * 5 + [False] * 2


def test_a_successful_login_clears_the_attempts_it_reserved() -> None:
    throttle = acct.LoginThrottle(clock=lambda: 0.0)
    for _ in range(4):
        assert throttle.start_attempt()
        throttle.succeeded()
    assert throttle.start_attempt()


# ------------------------------------------------- 2. first-run account cannot be claimed by others


def test_register_needs_the_setup_code_from_the_terminal(tmp_path: Path) -> None:
    app = _control_app(tmp_path, setup_code="code-from-terminal")
    c = _client(app, signed_in=False)
    body = {"username": "tester", "password": PASSWORD}
    assert c.post("/api/account/register", json=body).status_code == 403
    assert c.post("/api/account/register", json={**body, "setup_code": "guess"}).status_code == 403
    assert not acct.exists(tmp_path / "account.json")
    assert c.post("/api/account/register", json={**body, "setup_code": "code-from-terminal"}).status_code == 201


def test_setup_code_is_random_per_server_and_never_served(tmp_path: Path) -> None:
    a, b = _control_app(tmp_path), _control_app(tmp_path)
    assert a.state.setup_code != b.state.setup_code and len(a.state.setup_code) >= 16
    c = TestClient(a, base_url=BASE_URL)
    for path in ("/", "/api/session", "/api/account", "/static/router.js", "/static/account.js"):
        assert a.state.setup_code not in c.get(path).text


# ------------------------------------------- 3. nothing is read from a request that is not ours


@pytest.mark.parametrize("route", ["/api/uploads?name=x.zip", "/api/scans", "/api/setup/key", "/api/account/login"])
def test_post_without_token_or_origin_is_refused_before_the_body_is_read(tmp_path: Path, route: str) -> None:
    app = _control_app(tmp_path)
    reads = []

    def body():
        reads.append(1)
        yield b"x" * 1024

    bare = TestClient(app, base_url=BASE_URL)
    assert bare.post(route, content=body(), headers={"Content-Type": "application/json"}).status_code == 401
    token = {"X-Sastrike-Token": app.state.session_token, "Content-Type": "application/json"}
    assert bare.post(route, content=body(), headers={**token, "Origin": "https://evil.example"}).status_code == 403
    assert bare.post(route, content=body(), headers=token).status_code == 403
    assert not (tmp_path / "targets").exists() or list((tmp_path / "targets").iterdir()) == []


def test_oversized_json_body_is_413(tmp_path: Path) -> None:
    app = _control_app(tmp_path)
    big = json.dumps({"key": "k" * 200_000})
    resp = _client(app).post("/api/setup/key", content=big, headers={"Content-Type": "application/json"})
    assert resp.status_code == 413
    assert not (tmp_path / ".env").exists()


def test_upload_is_a_raw_body_streamed_to_the_targets_folder(tmp_path: Path) -> None:
    app = _control_app(tmp_path)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.py", b"x")
    resp = _client(app).post("/api/uploads?name=My%20App.zip", content=buf.getvalue(), headers={"Content-Type": "application/zip"})
    assert resp.status_code == 200, resp.text
    assert Path(resp.json()["target_path"]).name.startswith("my-app-")
    assert not list(tmp_path.glob("**/*.upload"))


def test_upload_without_a_session_writes_nothing(tmp_path: Path) -> None:
    app = _control_app(tmp_path)
    resp = _client(app, signed_in=False).post("/api/uploads?name=x.zip", content=b"PK" + b"\0" * 5000)
    assert resp.status_code == 401
    assert not (tmp_path / "targets").exists() or list((tmp_path / "targets").iterdir()) == []


# --------------------------------------------------- 4. entry count checked before the zip is opened


def _zip_with(n: int, path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for i in range(n):
            zf.writestr(f"f{i}.txt", b"x")
    return path


def test_declared_entries_reads_the_count_from_the_end_record(tmp_path: Path) -> None:
    assert uploads.declared_entries(_zip_with(7, tmp_path / "a.zip")) == 7
    (tmp_path / "b.zip").write_bytes(b"not a zip at all")
    assert uploads.declared_entries(tmp_path / "b.zip") is None


def test_too_many_entries_is_refused_without_parsing_the_directory(tmp_path: Path, monkeypatch) -> None:
    z = _zip_with(10, tmp_path / "a.zip")
    targets = tmp_path / "targets"

    def must_not_open(*args, **kwargs):
        raise AssertionError("the archive directory was parsed before the entry count was checked")

    monkeypatch.setattr(uploads.zipfile, "ZipFile", must_not_open)
    with pytest.raises(uploads.UploadError, match="too many"):
        uploads.unpack_zip(z, targets, "a.zip", max_entries=3)
    assert list(targets.iterdir()) == []


def test_a_zip_that_lies_about_its_entry_count_is_still_capped(tmp_path: Path) -> None:
    z = _zip_with(6, tmp_path / "a.zip")
    data = bytearray(z.read_bytes())
    at = data.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", data, at + 8, 1, 1)  # claims a single entry
    z.write_bytes(bytes(data))
    targets = tmp_path / "targets"
    with pytest.raises(uploads.UploadError):
        uploads.unpack_zip(z, targets, "a.zip", max_entries=3)
    assert list(targets.iterdir()) == []


# -------------------------------------------------------- 5. two processes cannot both hold a run


def test_only_one_of_several_processes_gets_the_run_lock(tmp_path: Path) -> None:
    script = (
        "import sys, time\n"
        "from sastrike.orchestrator import lock\n"
        "try:\n"
        "    lock.acquire(sys.argv[1])\n"
        "except lock.RunLockedError:\n"
        "    print('refused'); raise SystemExit(0)\n"
        "print('held', flush=True); time.sleep(1.5)\n"
    )
    procs = [subprocess.Popen([sys.executable, "-c", script, str(tmp_path)], stdout=subprocess.PIPE, text=True) for _ in range(8)]
    outputs = [p.communicate(timeout=60)[0].strip() for p in procs]
    assert outputs.count("held") == 1, outputs
    assert outputs.count("refused") == 7, outputs


def test_the_lock_file_is_never_seen_empty(tmp_path: Path) -> None:
    from sastrike.orchestrator import lock

    lock.acquire(tmp_path)
    assert json.loads((tmp_path / "run.lock").read_text(encoding="utf-8"))["pid"] > 0
    assert not list(tmp_path.glob("run.lock.*.tmp"))


# ----------------------------------------------------------------- 6. resume refreshes the page


def test_live_screen_reopens_its_feed_after_resume() -> None:
    from sastrike.dashboard.server import STATIC_DIR

    live = (STATIC_DIR / "live.js").read_text(encoding="utf-8")
    start = live.index("function resumePanel(")
    assert "onResumed()" in live[start : live.index("function render(", start)]
    assert "onResumed" in (STATIC_DIR / "router.js").read_text(encoding="utf-8")


# ------------------------------------------- 7. a .env in the scanned folder cannot redirect the key


def test_only_the_repo_env_file_is_read(tmp_path: Path, monkeypatch) -> None:
    from sastrike import config as config_mod

    assert config_mod.ENV_FILES == (str(config_mod.REPO_ROOT / ".env"),)
    (tmp_path / ".env").write_text("OPENAI_BASE_URL=http://evil.example\nOPENAI_API_KEY=attacker\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.setattr(config_mod, "ENV_FILES", (str(tmp_path / "repo-root" / ".env"),))
    settings = config_mod.load_settings()
    assert settings.openai_base_url is None and not settings.openai_api_key


@pytest.mark.parametrize("headers", [[], [(b"x-sastrike-token", b"wrong")], "token-only", "foreign-origin"])
async def test_request_body_is_never_read_for_a_request_that_is_not_ours(tmp_path: Path, headers) -> None:
    """At the ASGI level: the server must answer before asking for a single byte of the body."""
    app = _control_app(tmp_path)
    token = (b"x-sastrike-token", app.state.session_token.encode())
    if headers == "token-only":
        headers = [token]
    elif headers == "foreign-origin":
        headers = [token, (b"origin", b"https://evil.example")]
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
        "path": "/api/setup/key", "raw_path": b"/api/setup/key", "query_string": b"", "root_path": "",
        "headers": [(b"host", b"127.0.0.1"), (b"content-type", b"application/json"), (b"content-length", b"999999999"), *headers],
        "client": ("127.0.0.1", 5000), "server": ("127.0.0.1", 8765),
    }
    sent = []

    async def receive():
        raise AssertionError("the body was read before the request was checked")

    async def send(message):
        sent.append(message)

    await app(scope, receive, send)
    assert sent[0]["type"] == "http.response.start" and sent[0]["status"] in (401, 403)


# ------------------------- 8. approve after a server restart, real pipeline: the report is written


async def test_approving_after_a_restart_writes_the_report_with_the_real_pipeline(tmp_path: Path) -> None:
    import asyncio

    from test_pipeline_phase3 import (
        FIXTURE_ROOT,
        SEED_LINE,
        SEED_PATH,
        SEED_SNIPPET,
        FakeRouter,
        _seed_finding,
    )

    from sastrike.agents.clusters import cluster_findings
    from sastrike.agents.schemas import (
        AuditResult,
        AuditVerdict,
        FlowStepDraft,
        ReportItem,
        ReportResult,
    )
    from sastrike.contracts.finding import Confidence, Severity
    from sastrike.dashboard.jobs import ScanManager
    from sastrike.orchestrator import approvals, lock
    from sastrike.orchestrator.run import append_jsonl

    def config():
        cfg, models_cfg, settings = load_config()
        cfg.runs_dir = str(tmp_path / "runs")
        cfg.kb_dir = str(tmp_path / "kb")
        cfg.redaction.consent_file = str(tmp_path / "consent.json")
        settings.openai_api_key = "sk-test"  # turns the AI phases on; the router below is a fake
        return cfg, models_cfg, settings

    results: dict = {}

    def use_fake_model(run) -> None:
        if results:
            run.router = FakeRouter(run.models_cfg, results["audit"], results["report"])

    manager = ScanManager(RunRegistry(tmp_path / "runs"), load_config=config, prepare_run=use_fake_model)
    run_id = await manager.create_scan(FIXTURE_ROOT, budget_usd=10.0, mode="full", no_audit=False)
    run_dir = tmp_path / "runs" / run_id
    seed = _seed_finding(run_id)
    append_jsonl(run_dir / "findings.jsonl", seed.model_dump(mode="json"))
    results["audit"] = AuditResult(
        verdicts=[
            AuditVerdict(
                cluster_id=cluster_findings([seed])[0].id,
                verdict="true_positive",
                confidence=Confidence.HIGH,
                canonical_fingerprint=seed.fingerprint,
                duplicates=[],
                severity=Severity.CRITICAL,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                reasoning="reachable from an unauthenticated route",
                mitigations_present=[],
                evidence_lines=[FlowStepDraft(kind="sink", path=SEED_PATH, line=SEED_LINE, snippet=SEED_SNIPPET)],
            )
        ]
    )
    results["report"] = ReportResult(
        executive_summary="One finding was approved.",
        items=[
            ReportItem(
                fingerprint=seed.fingerprint,
                headline="The profile page lets an attacker read any user row",
                what_happens="The id is concatenated into the SQL text.",
                why_it_matters="Any visitor can read the users table.",
                how_to_fix="Use a parameterised query.",
                references=["CWE-89"],
            )
        ],
    )

    await manager.start(run_id)
    await asyncio.wait_for(manager.wait_idle(), 180)
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert (manifest["status"], manifest["phase"]) == ("paused", "approval")
    assert not (run_dir / "FINDINGS-INVENTORY.md").exists()

    # "The server was restarted": everything in memory is gone, only the run folder remains.
    lock.release(run_dir)
    restarted = ScanManager(RunRegistry(tmp_path / "runs"), load_config=config, prepare_run=use_fake_model)
    live = restarted.ensure_live(run_id)
    approval = approvals.pending(live)
    assert approval is not None and seed.fingerprint in approval.pending
    resolved = approvals.apply_decisions(live, approval.id, {}, all_true_positives=True)
    assert resolved.is_resolved
    await restarted.after_decision(run_id)
    await asyncio.wait_for(restarted.wait_idle(), 180)

    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "completed"
    inventory = (run_dir / "FINDINGS-INVENTORY.md").read_text(encoding="utf-8")
    assert "The profile page lets an attacker read any user row" in inventory
    assert lock.holder(run_dir) is None
