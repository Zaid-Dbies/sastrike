"""FastAPI dashboard server. `RunRegistry` maps run_id -> live Run for this process (e.g. `sastrike
scan`'s own run); any other run_id is replayed from `runs/<id>/events.jsonl` on disk (e.g. `sastrike
dashboard` browsing past runs). The websocket protocol is identical either way from the client's point
of view: `{"type": "history", "events": [...]}` first, then either live `{"type": "event", ...}`
messages forever, or a single `{"type": "end"}` and close for a finished/replayed run.

Sibling-module imports (`sastrike.orchestrator.bus`) are done locally inside the route handlers so this
module stays importable (and testable with only replay-from-disk fixtures) even before that module
exists.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import uvicorn
from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, field_validator
from starlette.middleware.trustedhost import TrustedHostMiddleware

from sastrike import config as config_mod
from sastrike.config import REPO_ROOT, SastrikeConfig
from sastrike.dashboard import account as accounts
from sastrike.dashboard import keystore, setup_checks, share, uploads
from sastrike.logging import get_logger

log = get_logger(__name__)

STATIC_DIR = Path(__file__).parent / "static"

# `orchestrator/run.py::_new_run_id`: UTC `YYYYMMDD-HHMMSS-` + 3 random bytes as hex. Anything else is
# not a run and never reaches the filesystem (`/api/runs/%2e%2e` used to read runs/../manifest.json).
RUN_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
# DNS-rebinding defence: the dashboard only answers to loopback Host headers, and a browser WebSocket
# must come from a loopback page.
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]


def valid_run_id(run_id: str) -> bool:
    return bool(RUN_ID_RE.fullmatch(run_id))


def _require_run_id(run_id: str) -> None:
    if not valid_run_id(run_id):
        raise HTTPException(status_code=404, detail="run not found")


def origin_allowed(origin: str | None) -> bool:
    """No Origin header (a non-browser client) is allowed; otherwise it must be `http://127.0.0.1` or
    `http://localhost`, with any port or none, and nothing else (`http://127.0.0.1.evil.example` is not)."""
    if origin is None:
        return True
    try:
        parts = urlsplit(origin)
        parts.port  # noqa: B018 - raises ValueError on a malformed port
    except ValueError:
        return False
    return (
        parts.scheme == "http"
        and parts.hostname in ALLOWED_HOSTS
        and parts.path in ("", "/")
        and not parts.username
        and not parts.password
    )


class RunRegistry:
    """run_id -> live Run for this process; everything else is read from disk."""

    def __init__(self, runs_dir: Path) -> None:
        self.runs_dir = Path(runs_dir)
        self._live: dict[str, Any] = {}

    def register(self, run: Any) -> None:
        self._live[run.run_id] = run

    def unregister(self, run_id: str) -> None:
        self._live.pop(run_id, None)

    def get_live(self, run_id: str) -> Any | None:
        return self._live.get(run_id)

    def run_dir(self, run_id: str) -> Path:
        return self.runs_dir / run_id

    def _manifest_paths(self) -> list[Path]:
        if not self.runs_dir.exists():
            return []
        return sorted(self.runs_dir.glob("*/manifest.json"))

    def list_manifests(self) -> list[dict]:
        out: list[dict] = []
        for p in self._manifest_paths():
            try:
                out.append(json.loads(p.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                log.warning("dashboard.bad_manifest", path=str(p))
                continue
        out.sort(key=lambda m: m.get("created_at", ""), reverse=True)
        return out


def _totals_from_spend_file(path: Path) -> dict:
    by_agent: dict[str, float] = {}
    by_phase: dict[str, float] = {}
    total_usd = 0.0
    total_tokens = 0
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            by_agent[rec["agent"]] = by_agent.get(rec["agent"], 0.0) + rec["usd"]
            by_phase[rec["phase"]] = by_phase.get(rec["phase"], 0.0) + rec["usd"]
            total_usd += rec["usd"]
            total_tokens += rec.get("input_tokens", 0) + rec.get("output_tokens", 0)
    return {"by_agent": by_agent, "by_phase": by_phase, "total_usd": total_usd, "total_tokens": total_tokens}


def _hidden_count(findings_path: Path) -> int:
    """Memory: distinct fingerprints whose CURRENT state (last line per finding id) is REJECTED
    and marked hidden by memory -- the "the dashboard shows the hidden count" number."""
    if not findings_path.exists():
        return 0
    last: dict[str, dict] = {}
    for line in findings_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        last[rec.get("id", "")] = rec
    return len(
        {
            r.get("fingerprint")
            for r in last.values()
            if r.get("status") == "rejected" and ((r.get("extra") or {}).get("kb") or {}).get("state") == "hidden"
        }
    )


CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self' ws://127.0.0.1:* ws://localhost:*; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)
TOKEN_HEADER = "X-Sastrike-Token"


def require_token(request: Request) -> None:
    """Every API route: the caller must present this process's session token. Another website open in
    the same browser can send requests to 127.0.0.1 but cannot read `/api/session`, so it never has it."""
    sent = request.headers.get(TOKEN_HEADER, "")
    if not secrets.compare_digest(sent.encode(), request.app.state.session_token.encode()):
        raise HTTPException(status_code=401, detail="missing or wrong session token")


def require_same_origin(request: Request) -> None:
    """Every state-changing route: the browser must say the request comes from our own page. A missing
    Origin is refused here (unlike the websocket rule) because browsers always send it on a POST."""
    origin = request.headers.get("origin")
    if origin is None or not origin_allowed(origin):
        raise HTTPException(status_code=403, detail="cross-site request refused")


SESSION_COOKIE = "sastrike_session"


def require_session(request: Request) -> None:
    """Signed-in users only. The one exception: a dashboard embedded in `sastrike scan` on a machine
    where no account was ever created stays open (token only), so the command line is never locked
    out by a UI the user has not set up."""
    state = request.app.state
    if not state.control and not accounts.exists(state.account_path):
        return
    if not state.sessions.valid(request.cookies.get(SESSION_COOKIE)):
        raise HTTPException(status_code=401, detail="sign in first")


class Credentials(BaseModel):
    username: str = ""
    password: str = ""
    setup_code: str = ""


MAX_JSON_BODY = 64 * 1024
UNSAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


class PreBodyGuard:
    """Refuses a state-changing API request that is not from our own page BEFORE reading its body.

    FastAPI reads the request body before it runs a route's dependencies, so without this a page on
    another site could make the server buffer a huge body (memory, or disk for an upload) just by
    sending it, even though the request would be refused afterwards. This runs first: no token or no
    allowed Origin means an immediate answer, and a body larger than the route allows is cut off."""

    def __init__(self, app: Any, *, token: str) -> None:
        self.app = app
        self.token = token.encode()

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope["method"] not in UNSAFE_METHODS or not scope["path"].startswith("/api/"):
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        if not secrets.compare_digest(headers.get(b"x-sastrike-token", b""), self.token):
            await self._refuse(send, 401, "missing or wrong session token")
            return
        origin = headers.get(b"origin")
        if origin is None or not origin_allowed(origin.decode("latin-1")):
            await self._refuse(send, 403, "cross-site request refused")
            return
        limit = uploads.MAX_ZIP_BYTES if scope["path"] == "/api/uploads" else MAX_JSON_BODY
        declared = headers.get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > limit):
            await self._refuse(send, 413, "the request is too large")
            return

        seen = 0

        async def capped_receive() -> dict:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:  # no (or a false) Content-Length: stop feeding the app
                    return {"type": "http.disconnect"}
            return message

        await self.app(scope, capped_receive, send)

    @staticmethod
    async def _refuse(send: Any, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
            }
        )
        await send({"type": "http.response.body", "body": body})


MAX_BUDGET_USD = 1000.0
REPORT_FILES = ("FINDINGS-INVENTORY.md", "findings.sarif")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _checked_budget(value: float | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not math.isfinite(value) or not (0 < value <= MAX_BUDGET_USD):
        raise ValueError(f"the budget must be more than 0 and at most {MAX_BUDGET_USD:.0f} USD")
    return float(value)


class PriceBody(BaseModel):
    """The user's own price for a model, in USD per million tokens. Every box empty: no price."""

    input: float | None = None
    output: float | None = None
    cached_input: float | None = None


class KeyBody(BaseModel):
    key: str = ""
    # Which provider the key is for, and optionally one model for every AI step. Left out: the key is
    # saved for the provider already in use and nothing else changes.
    provider: str | None = None
    model: str | None = None
    # Saved together with the provider: a model for the Auditor alone, and the user's own prices for
    # the model and for the Auditor's model. Left out (or empty) with a provider: removed.
    auditor_model: str | None = None
    price: PriceBody | None = None
    auditor_price: PriceBody | None = None


class NewScan(BaseModel):
    target_path: str
    budget_usd: float | None = None
    mode: Literal["auto", "full"] = "auto"
    no_audit: bool = False

    _budget = field_validator("budget_usd")(_checked_budget)


class StartBody(BaseModel):
    budget_usd: float | None = None
    proceed_over_estimate: bool = False

    _budget = field_validator("budget_usd")(_checked_budget)


class ResumeBody(BaseModel):
    budget_usd: float | None = None

    _budget = field_validator("budget_usd")(_checked_budget)


def _last_findings(findings_path: Path) -> list[dict]:
    """The current state of every finding (last line per id), most severe first."""
    last: dict[str, dict] = {}
    if findings_path.exists():
        for line in findings_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict) and rec.get("id"):
                last[rec["id"]] = rec
    return sorted(
        last.values(),
        key=lambda r: (
            SEVERITY_ORDER.get(str(r.get("severity", "")).lower(), 9),
            str((r.get("location") or {}).get("path", "")),
            int((r.get("location") or {}).get("start_line") or 0),
        ),
    )


def create_app(
    cfg: SastrikeConfig,
    registry: RunRegistry,
    *,
    control: bool = False,
    manager: Any | None = None,
    account_path: Path | None = None,
    env_path: Path | None = None,
    targets_dir: Path | None = None,
    home: Path | None = None,
    setup_code: str | None = None,
    shared_folder: uploads.SharedFolder | None = None,
) -> FastAPI:
    """`control=True` (used by `sastrike ui`) adds the routes that start things: setup, upload, scan,
    stop, resume. `control=False` is the watch-and-approve dashboard `sastrike scan` embeds."""
    app = FastAPI(title="Sastrike dashboard")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
    app.state.session_token = secrets.token_urlsafe(32)
    # Shown only in the terminal that started the server (and in the link it opens). Creating the
    # account needs it, so another user or program on this machine cannot register first.
    app.state.setup_code = setup_code or secrets.token_urlsafe(16)
    app.add_middleware(PreBodyGuard, token=app.state.session_token)

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        # The page shows text taken from scanned code and from the model. The scripts never turn that
        # text into markup; this policy is the second line: no inline script, nothing loaded from
        # elsewhere, and the page cannot be framed by another site.
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(RequestValidationError)
    async def _plain_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # FastAPI's default answer echoes what was sent. That could put a password or an API key back
        # into a response (and it cannot serialise NaN at all), so only say where the problem is.
        problems = [
            {"field": ".".join(str(part) for part in err.get("loc", ()) if part != "body"), "problem": err.get("msg", "")}
            for err in exc.errors()
        ]
        summary = "; ".join(f"{p['field']}: {p['problem']}" if p["field"] else p["problem"] for p in problems)
        return JSONResponse({"detail": summary or "invalid request", "errors": problems}, status_code=422)
    app.state.control = control
    app.state.manager = manager
    app.state.account_path = account_path or accounts.default_path()
    env_file = env_path or keystore.default_env_path()
    targets_root = targets_dir or config_mod.targets_path()
    home_dir = home or Path.home()
    # In Docker: the one folder of projects the container is given (see docker-compose.yml).
    shared = shared_folder or uploads.shared_from_env(home_dir)
    app.state.sessions = accounts.Sessions()
    app.state.throttle = accounts.LoginThrottle()
    # Account routes: token (+ origin) but no session, since they are how a session starts.
    open_post = [Depends(require_token), Depends(require_same_origin)]
    token_only = [Depends(require_token), Depends(require_session)]
    token_and_origin = [Depends(require_token), Depends(require_same_origin), Depends(require_session)]

    def _signed_in_response(status_code: int) -> JSONResponse:
        resp = JSONResponse({"ok": True}, status_code=status_code)
        resp.set_cookie(
            SESSION_COOKIE,
            app.state.sessions.create(),
            max_age=accounts.SESSION_SECONDS,
            path="/",
            httponly=True,
            samesite="strict",
            secure=False,  # plain HTTP on loopback; a Secure cookie would never be sent back
        )
        return resp

    @app.get("/api/account")
    async def account_state(request: Request) -> dict:
        return {
            "exists": accounts.exists(app.state.account_path),
            "signed_in": app.state.sessions.valid(request.cookies.get(SESSION_COOKIE)),
        }

    if control:

        @app.post("/api/account/register", dependencies=open_post)
        async def account_register(body: Credentials) -> JSONResponse:
            if not secrets.compare_digest(body.setup_code.encode(), app.state.setup_code.encode()):
                raise HTTPException(
                    status_code=403,
                    detail="Wrong setup code. Use the link (or the code) printed in the terminal where Sastrike was started.",
                )
            try:
                accounts.register(body.username, body.password, app.state.account_path)
            except accounts.AccountExistsError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except accounts.AccountError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            return _signed_in_response(201)

    @app.post("/api/account/login", dependencies=open_post)
    async def account_login(body: Credentials) -> JSONResponse:
        throttle = app.state.throttle
        # The attempt is counted before the (slow) password check, so parallel guesses cannot outrun the limit.
        if not throttle.start_attempt():
            raise HTTPException(status_code=429, detail="too many wrong passwords; wait a minute and try again")
        ok = await asyncio.to_thread(accounts.verify, body.username, body.password, app.state.account_path)
        if not ok:
            raise HTTPException(status_code=401, detail="wrong username or password")
        throttle.succeeded()
        return _signed_in_response(200)

    @app.post("/api/account/logout", dependencies=open_post)
    async def account_logout(request: Request) -> JSONResponse:
        app.state.sessions.drop(request.cookies.get(SESSION_COOKIE))
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    @app.get("/api/session")
    async def session(request: Request) -> dict:
        """Hands the token to our own page only: a cross-site fetch is refused, and even if it were not,
        the browser's same-origin policy stops the other site from reading the answer."""
        fetch_site = request.headers.get("sec-fetch-site")
        origin = request.headers.get("origin")
        if (fetch_site is not None and fetch_site not in ("same-origin", "none")) or (
            origin is not None and not origin_allowed(origin)
        ):
            raise HTTPException(status_code=403, detail="cross-site request refused")
        return {"token": app.state.session_token, "control": control}

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/runs", dependencies=token_only)
    async def list_runs() -> list[dict]:
        from sastrike.orchestrator import lock

        active = manager.active_run_id if manager is not None else None
        rows = registry.list_manifests()
        for row in rows:
            run_id = str(row.get("run_id", ""))
            pid = lock.holder(registry.run_dir(run_id)) if valid_run_id(run_id) else None
            row["locked_by_other"] = pid is not None and pid != os.getpid()
            row["active"] = run_id == active
            if valid_run_id(run_id):
                row.update(share.run_summary(registry.run_dir(run_id)))
        return rows

    @app.get("/api/runs/{run_id}/share", dependencies=token_only)
    async def get_share_report(run_id: str) -> HTMLResponse:
        """A single self-contained HTML report that can be sent to someone else."""
        _require_run_id(run_id)
        run_dir = registry.run_dir(run_id)
        manifest_path = run_dir / "manifest.json"
        if not manifest_path.exists():
            raise HTTPException(status_code=404, detail="run not found")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        page = share.render_share_html(run_dir, manifest)
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", str(manifest.get("target_name") or "project")).strip("-")[:60] or "project"
        return HTMLResponse(
            page, headers={"Content-Disposition": f'attachment; filename="sastrike-report-{safe_name}.html"'}
        )

    @app.get("/api/runs/{run_id}/findings", dependencies=token_only)
    async def get_findings(run_id: str) -> list[dict]:
        _require_run_id(run_id)
        run_dir = registry.run_dir(run_id)
        if not (run_dir / "manifest.json").exists():
            raise HTTPException(status_code=404, detail="run not found")
        return _last_findings(run_dir / "findings.jsonl")

    @app.get("/api/runs/{run_id}/approval", dependencies=token_only)
    async def get_approval(run_id: str) -> dict:
        """What the review is still waiting on. Decisions are made per fingerprint, and several finding
        records can share one, so the page asks here instead of inferring it from finding statuses."""
        _require_run_id(run_id)
        from types import SimpleNamespace

        from sastrike.orchestrator import approvals

        try:
            approval = approvals.pending(SimpleNamespace(run_dir=registry.run_dir(run_id)))
        except ValueError:  # a damaged approvals.json: treat as nothing open, the run page still loads
            approval = None
        if approval is None:
            return {"approval_id": None, "remaining": [], "resolved": True}
        remaining = sorted(set(approval.pending) - set(approval.decisions))
        return {"approval_id": approval.id, "remaining": remaining, "resolved": approval.is_resolved}

    @app.get("/api/runs/{run_id}/coverage", dependencies=token_only)
    async def get_coverage(run_id: str) -> dict:
        _require_run_id(run_id)
        db_path = registry.run_dir(run_id) / "index.sqlite"
        if not db_path.exists():
            return {"available": False, "counts": {}, "not_analyzed": []}
        from sastrike.index.db import CodeIndexDB

        db = CodeIndexDB(db_path)
        try:
            entries = db.coverage()
        finally:
            db.close()
        counts: dict[str, int] = {}
        for e in entries:
            counts[e.status.value] = counts.get(e.status.value, 0) + 1
        skipped = [e.model_dump(mode="json") for e in entries if e.status.value in ("skipped", "parse-failed", "unsupported")]
        return {"available": True, "counts": counts, "not_analyzed": skipped[:500]}

    @app.get("/api/runs/{run_id}/files/{name}", dependencies=token_only)
    async def get_report_file(run_id: str, name: str) -> FileResponse:
        _require_run_id(run_id)
        if name not in REPORT_FILES:  # a fixed list: no path is ever built from what the caller sent
            raise HTTPException(status_code=404, detail="no such report file")
        path = registry.run_dir(run_id) / name
        if not path.is_file():
            raise HTTPException(status_code=404, detail="that report has not been written yet")
        return FileResponse(path, filename=f"{run_id}-{name}")

    if control:
        _add_control_routes(
            app,
            cfg,
            manager,
            token_only=token_only,
            token_and_origin=token_and_origin,
            env_file=env_file,
            targets_root=targets_root,
            home_dir=home_dir,
            shared=shared,
            registry=registry,
        )

    @app.get("/api/runs/{run_id}", dependencies=token_only)
    async def get_run(run_id: str) -> dict:
        _require_run_id(run_id)
        run_dir = registry.run_dir(run_id)
        manifest_path = run_dir / "manifest.json"
        if not manifest_path.exists():
            raise HTTPException(status_code=404, detail="run not found")
        data: dict[str, Any] = {"manifest": json.loads(manifest_path.read_text(encoding="utf-8"))}
        estimate_path = run_dir / "estimate.json"
        if estimate_path.exists():
            data["estimate"] = json.loads(estimate_path.read_text(encoding="utf-8"))
        aset_path = run_dir / "aset.json"
        if aset_path.exists():
            try:
                aset = json.loads(aset_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                aset = {}
            data["aset"] = {
                key: aset.get(key) for key in ("mode", "included_files", "changed_files", "excluded_by_reason")
            }
        live = registry.get_live(run_id)
        data["totals"] = live.telemetry.totals() if live is not None else _totals_from_spend_file(run_dir / "spend.jsonl")
        data["memory"] = {"hidden": _hidden_count(run_dir / "findings.jsonl")}
        return data

    @app.get("/api/runs/{run_id}/events", dependencies=token_only)
    async def get_events(run_id: str, since: int = 0) -> list[dict]:
        _require_run_id(run_id)
        # Always from disk: every event is written as it is emitted, and a run reloaded after a restart
        # only remembers in memory what happened since the reload.
        run_dir = registry.run_dir(run_id)
        if not (run_dir / "events.jsonl").exists():
            raise HTTPException(status_code=404, detail="run not found")
        from sastrike.orchestrator.bus import EventBus

        events = EventBus.replay(run_dir)
        return [e.model_dump(mode="json") for e in events if e.seq >= since]

    @app.post("/api/runs/{run_id}/approvals/{approval_id}", dependencies=token_and_origin)
    async def resolve_approval(run_id: str, approval_id: str, body: dict[str, Any]) -> dict:
        """`body`: {"decisions": {fingerprint: "approve"|"reject"}} and/or {"all_true_positives": true}
        (the dashboard's "Approve all true positives" button posts that alone). Only a live run can be
        resolved -- there is a real Run object here to persist findings.jsonl/approvals.json against
        and, if this resolves everything pending, to flip back to RUNNING."""
        _require_run_id(run_id)
        live = registry.get_live(run_id)
        if live is None and manager is not None and (registry.run_dir(run_id) / "manifest.json").exists():
            # After a restart nothing is live; the manager reloads the paused run so the review can go on.
            from sastrike.dashboard.jobs import ScanStateError

            try:
                live = manager.ensure_live(run_id)
            except ScanStateError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
        if live is None:
            raise HTTPException(status_code=409, detail="run is not live; approvals can only be resolved on a live run")

        from sastrike.orchestrator import approvals

        decisions = body.get("decisions") or {}
        all_true_positives = bool(body.get("all_true_positives", False))
        try:
            approval = approvals.apply_decisions(
                live, approval_id, decisions, all_true_positives=all_true_positives
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        remaining = sorted(set(approval.pending) - set(approval.decisions))
        if approval.is_resolved and manager is not None:
            from sastrike.dashboard.jobs import ScanBusyError, ScanStateError

            try:
                await manager.after_decision(run_id)  # carry on to the report without a terminal
            except (ScanBusyError, ScanStateError) as exc:
                log.warning("dashboard.auto_resume_skipped", run_id=run_id, reason=str(exc))
        return {
            "ok": True,
            "resolved": approval.is_resolved,
            "pending": remaining,
            "memory": {fp: approval.pending[fp].memory for fp in remaining},
            "hidden": approval.hidden,
            "share_suggestions": approval.share_suggestions,
        }

    @app.websocket("/ws/{run_id}")
    async def ws_run(websocket: WebSocket, run_id: str) -> None:
        sent = websocket.query_params.get("token", "")
        token_ok = secrets.compare_digest(sent.encode(), app.state.session_token.encode())
        needs_session = control or accounts.exists(app.state.account_path)
        session_ok = not needs_session or app.state.sessions.valid(websocket.cookies.get(SESSION_COOKIE))
        if (
            not token_ok
            or not session_ok
            or not valid_run_id(run_id)
            or not origin_allowed(websocket.headers.get("origin"))
        ):
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        await websocket.accept()
        live = registry.get_live(run_id)

        if live is not None:
            from sastrike.orchestrator.bus import EventBus

            # Subscribe first, then read the history from disk (complete even for a run reloaded after
            # a restart); anything that arrives on the queue but is already in the history is skipped.
            queue = live.bus.subscribe()
            history = EventBus.replay(registry.run_dir(run_id)) or live.bus.history()
            last_seq = history[-1].seq if history else -1
            await websocket.send_json({"type": "history", "events": [e.model_dump(mode="json") for e in history]})
            try:
                while True:
                    event = await queue.get()
                    if event.seq <= last_seq:
                        continue
                    await websocket.send_json({"type": "event", "event": event.model_dump(mode="json")})
            except WebSocketDisconnect:
                pass
            finally:
                live.bus.unsubscribe(queue)
            return

        run_dir = registry.run_dir(run_id)
        if not (run_dir / "events.jsonl").exists():
            await websocket.send_json({"type": "history", "events": []})
            await websocket.send_json({"type": "end"})
            await websocket.close()
            return

        from sastrike.orchestrator.bus import EventBus

        events = EventBus.replay(run_dir)
        await websocket.send_json({"type": "history", "events": [e.model_dump(mode="json") for e in events]})
        await websocket.send_json({"type": "end"})
        await websocket.close()

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    return app


def _add_control_routes(
    app: FastAPI,
    cfg: SastrikeConfig,
    manager: Any,
    *,
    token_only: list,
    token_and_origin: list,
    env_file: Path,
    targets_root: Path,
    home_dir: Path,
    shared: uploads.SharedFolder | None,
    registry: RunRegistry,
) -> None:
    """The routes that start things. Only `sastrike ui` gets these."""
    from sastrike.dashboard.jobs import ScanBusyError, ScanStateError

    def _state_error(exc: Exception) -> HTTPException:
        if isinstance(exc, ScanBusyError):
            return HTTPException(status_code=409, detail={"detail": str(exc), "active_run_id": exc.run_id})
        return HTTPException(status_code=409, detail=str(exc))

    @app.exception_handler(HTTPException)
    async def _flatten_detail(_request: Request, exc: HTTPException) -> JSONResponse:
        # Lets a handler attach extra fields next to "detail" (e.g. active_run_id) instead of nesting them.
        body = exc.detail if isinstance(exc.detail, dict) else {"detail": exc.detail}
        return JSONResponse(body, status_code=exc.status_code, headers=getattr(exc, "headers", None))

    async def _fresh_prices(*, for_an_estimate: bool = False) -> dict:
        """The model choice, after bringing the chosen service's published price list up to date.
        The list is public. For an estimate it is read every time; for Setup, which only shows the
        price, at most once a day. When the service cannot be reached the saved list is used."""
        from sastrike.router import published_prices

        choice = await asyncio.to_thread(setup_checks.model_choice, env_file)
        if choice["provider"] in published_prices.FEEDS:
            await published_prices.refresh(choice["provider"], force=for_an_estimate)
            choice = await asyncio.to_thread(setup_checks.model_choice, env_file)
        return choice

    @app.get("/api/setup", dependencies=token_only)
    async def get_setup() -> dict:
        await _fresh_prices()
        return await asyncio.to_thread(setup_checks.setup_state, cfg, env_file)

    def _require_price(choice: dict, *, no_audit: bool = False) -> None:
        """409 while a model in use has no known price: no cost is shown that is not a real one.
        `no_audit`: the scan skips the audit, so the Auditor's model is not in use."""
        problem = choice["price_problem_without_audit" if no_audit else "price_problem"]
        if problem:
            raise HTTPException(status_code=409, detail=problem)

    def _skips_the_audit(run_id: str) -> bool:
        try:
            manifest = json.loads((registry.run_dir(run_id) / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        return isinstance(manifest, dict) and manifest.get("no_audit") is True

    async def _require_model_setup(action: str, run_id: str) -> None:
        """409 unless the chosen provider has a key, a model to use and a price for it."""
        choice = await _fresh_prices()
        if keystore.key_source(env_file, choice["key_env"]) == "missing":
            raise HTTPException(status_code=409, detail=f"Add an API key in Setup before {action} a scan.")
        if choice["model_problem"]:
            raise HTTPException(status_code=409, detail=choice["model_problem"])
        _require_price(choice, no_audit=await asyncio.to_thread(_skips_the_audit, run_id))

    @app.post("/api/setup/key", dependencies=token_and_origin)
    async def save_key(body: KeyBody) -> dict:
        from sastrike.router.providers import get_provider

        current = setup_checks.model_choice(env_file)
        auditor_model: str | None = None
        price: tuple[str, str, str | None] | None = None
        auditor_price: tuple[str, str, str | None] | None = None
        try:
            if body.provider is None:
                name, model, choosing = current["provider"], None, False
            else:
                name, model = keystore.checked_choice(body.provider, body.model, current["provider"])
                choosing = True
                auditor_model = keystore.checked_model(body.auditor_model)
                mine, auditors = body.price or PriceBody(), body.auditor_price or PriceBody()
                price = keystore.checked_price(mine.input, mine.output, mine.cached_input, model=model, whose="the model")
                auditor_price = keystore.checked_price(
                    auditors.input, auditors.output, auditors.cached_input, model=auditor_model, whose="the Auditor model"
                )
            key_env = get_provider(name).key_env
            if choosing and current["provider_locked"] and name != current["provider"]:
                raise HTTPException(
                    status_code=409,
                    detail="the provider is set in your shell environment (SASTRIKE_PROVIDER); change it there",
                )
            if choosing and current["model_locked"] and (model or "") != current["model"]:
                raise HTTPException(
                    status_code=409,
                    detail="the model is set in your shell environment (SASTRIKE_MODEL); change it there",
                )
            if choosing and current["auditor_model_locked"] and (auditor_model or "") != current["auditor_model"]:
                raise HTTPException(
                    status_code=409,
                    detail="the Auditor model is set in your shell environment (SASTRIKE_AUDITOR_MODEL); change it there",
                )
            source = keystore.key_source(env_file, key_env)
            if body.key.strip():
                if source == "shell":
                    raise HTTPException(
                        status_code=409,
                        detail=f"the key comes from your shell environment ({key_env}); change it there",
                    )
                key = keystore.checked_key(body.key)
            elif source == "missing" or not choosing:
                raise keystore.InvalidKeyError("Paste the API key for this provider.")
            else:
                key = None  # a key for this provider is already saved: only the choice changes
        except (keystore.InvalidKeyError, keystore.InvalidChoiceError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        keystore.save_setup(
            env_file,
            key=key,
            key_env=key_env,
            provider=name if choosing else None,
            model=model,
            auditor_model=auditor_model,
            price=price,
            auditor_price=auditor_price,
        )
        await _fresh_prices()  # the service just chosen may publish the price of the model just named
        return {"key": keystore.key_source(env_file, key_env), "provider": name}

    @app.post("/api/setup/ping", dependencies=token_and_origin)
    async def ping() -> dict:
        return await setup_checks.ping_model()

    @app.post("/api/uploads", dependencies=token_and_origin)
    async def upload(request: Request, name: str = "upload.zip") -> dict:
        """The zip is the raw request body, streamed straight to a file in the targets folder. (A
        multipart form would be spooled to the system temp folder before this code could check anything.)"""
        targets_root.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(suffix=".upload", dir=targets_root)
        tmp_path = Path(tmp_name)
        try:
            received = 0
            with os.fdopen(fd, "wb") as out:
                async for chunk in request.stream():
                    received += len(chunk)
                    if received > uploads.MAX_ZIP_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail=f"The zip is larger than {uploads.MAX_ZIP_BYTES / 1024**3:.0f} GB.",
                        )
                    out.write(chunk)
            try:
                unpacked = await asyncio.to_thread(uploads.unpack_zip, tmp_path, targets_root, name[:200])
            except uploads.UploadError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        finally:
            tmp_path.unlink(missing_ok=True)
        return {
            "target_path": str(unpacked.target_path),
            "name": unpacked.target_path.name,
            "files": unpacked.files,
            "bytes": unpacked.bytes,
        }

    def _scan_target(raw: str) -> Path:
        """Either a folder this server unpacked (directly under the targets folder) or a folder in the
        user's home. Anything else is refused before a run exists."""
        try:
            candidate = Path(raw).resolve(strict=True) if raw.strip() else None
        except (OSError, RuntimeError, ValueError):
            candidate = None
        if candidate is not None and candidate.is_dir() and candidate.parent == targets_root.resolve():
            return candidate
        # In Docker the path may be typed as the user knows it on their own computer.
        inside = shared.to_inside(raw) if shared is not None else None
        try:
            return uploads.validate_folder(
                raw if inside is None else str(inside),
                home=home_dir,
                forbidden=[cfg.runs_path(), cfg.kb_path(), targets_root, REPO_ROOT / "src"],
            )
        except (uploads.FolderNotFoundError, uploads.FolderOutsideHomeError) as exc:
            if shared is None:
                raise
            raise uploads.UploadError(shared.not_shared_message()) from exc

    @app.get("/api/folders", dependencies=token_only)
    async def folders() -> dict:
        """What the folder option of New scan can read. Outside Docker: any folder in the home
        folder, so nothing is listed."""
        if shared is None:
            return {"shared": False, "host": "", "host_known": False, "inside": "", "projects": []}
        return {
            "shared": True,
            "host": shared.host,
            "host_known": shared.host_known,
            "inside": str(shared.inside),
            "projects": shared.projects(),
        }

    @app.post("/api/scans", dependencies=token_and_origin)
    async def new_scan(body: NewScan) -> dict:
        try:
            target = _scan_target(body.target_path)
        except uploads.UploadError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        # An estimate needs a real price to be an estimate: the price list is read again for each one.
        _require_price(await _fresh_prices(for_an_estimate=True), no_audit=body.no_audit)
        try:
            run_id = await manager.create_scan(
                target, budget_usd=body.budget_usd, mode=body.mode, no_audit=body.no_audit
            )
        except ScanStateError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"run_id": run_id}

    @app.get("/api/runs/{run_id}/consent", dependencies=token_only)
    async def consent(run_id: str) -> dict:
        _require_run_id(run_id)
        try:
            return {"text": manager.consent_text(run_id)}
        except ScanStateError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/runs/{run_id}/start", dependencies=token_and_origin)
    async def start(run_id: str, body: StartBody) -> dict:
        _require_run_id(run_id)
        await _require_model_setup("starting", run_id)
        try:
            await manager.start(run_id, budget_usd=body.budget_usd, proceed_over_estimate=body.proceed_over_estimate)
        except (ScanBusyError, ScanStateError) as exc:
            raise _state_error(exc) from exc
        return {"ok": True}

    @app.post("/api/runs/{run_id}/stop", dependencies=token_and_origin)
    async def stop(run_id: str) -> dict:
        _require_run_id(run_id)
        try:
            await manager.stop(run_id)
        except (ScanBusyError, ScanStateError) as exc:
            raise _state_error(exc) from exc
        return {"ok": True}

    @app.post("/api/runs/{run_id}/resume", dependencies=token_and_origin)
    async def resume(run_id: str, body: ResumeBody | None = None) -> dict:
        _require_run_id(run_id)
        await _require_model_setup("resuming", run_id)
        try:
            await manager.resume(run_id, budget_usd=body.budget_usd if body else None)
        except (ScanBusyError, ScanStateError) as exc:
            raise _state_error(exc) from exc
        return {"ok": True}


def bind_host(cfg: SastrikeConfig) -> str:
    """The address the server listens on. On a computer: the configured loopback address. Inside the
    Docker image: every interface of the container, because a published port cannot reach a server that
    listens on the container's own loopback. Who can reach it is then decided by how the port is
    published; the compose file publishes it on 127.0.0.1 only."""
    return "0.0.0.0" if config_mod.in_container() else cfg.dashboard.host


def public_url(cfg: SastrikeConfig) -> str:
    """The address the person opens. Never the listen-on-everything address."""
    if not config_mod.in_container():
        return f"http://{cfg.dashboard.host}:{cfg.dashboard.port}"
    # The port on the person's computer can differ from the one inside the container.
    raw = os.environ.get("SASTRIKE_PUBLIC_PORT", "").strip()
    port = int(raw) if raw.isdigit() and 0 < int(raw) < 65536 else cfg.dashboard.port
    return f"http://127.0.0.1:{port}"


class DashboardServer:
    """Runs uvicorn inside the caller's asyncio loop, so `sastrike scan` can serve its own live run in
    the same process/event loop that is driving the pipeline."""

    def __init__(
        self,
        cfg: SastrikeConfig,
        registry: RunRegistry,
        server: uvicorn.Server,
        task: asyncio.Task,
        manager: Any | None = None,
    ) -> None:
        self.cfg = cfg
        self.registry = registry
        self.server = server
        self.task = task
        self.manager = manager

    @classmethod
    async def start(cls, cfg: SastrikeConfig, registry: RunRegistry, *, control: bool = False) -> DashboardServer:
        """`control=True` is the full web UI (`sastrike ui`): it gets a ScanManager and can start scans."""
        manager = None
        if control:
            from sastrike.dashboard.jobs import ScanManager

            manager = ScanManager(registry)
        app = create_app(cfg, registry, control=control, manager=manager)
        config = uvicorn.Config(
            app, host=bind_host(cfg), port=cfg.dashboard.port, log_level="warning", lifespan="off"
        )
        config.install_signal_handlers = False
        server = uvicorn.Server(config)
        task = asyncio.create_task(server.serve())
        for _ in range(250):  # ~5s max
            if server.started:
                break
            await asyncio.sleep(0.02)
        return cls(cfg, registry, server, task, manager)

    def url(self) -> str:
        return public_url(self.cfg)

    async def stop(self) -> None:
        if self.manager is not None:
            await self.manager.shutdown()  # a running scan is stopped cleanly and can be resumed later
        self.server.should_exit = True
        try:
            await asyncio.wait_for(self.task, timeout=5)
        except (TimeoutError, asyncio.CancelledError):
            self.task.cancel()
