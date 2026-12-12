"""The single gate all live traffic passes through. It classifies every planned request BEFORE any
socket is opened (allow-list host, read-vs-change, hard blocks), does a best-effort pre-connect
resolve of the host to vet the resolved address (rejects loopback/link-local/metadata ranges per
target kind), never follows cross-host redirects, and caps the reply body against real bytes read.
The primary guard is the same-origin scheme+host+port check in `_same_origin`; the DNS vetting is
advisory only — httpx re-resolves independently at connect time, so the vetted address is not
pinned to the socket, and this does not protect against an attacker who controls DNS and rebinds
the name between the check and the connect. It also enforces a per-instance rate limit, a
per-finding volume cap, and a "site-hurt" pause after repeated server errors or a slow reply."""
from __future__ import annotations

import ipaddress
import socket
import time
from collections.abc import Callable
from enum import StrEnum
from typing import TYPE_CHECKING

import httpx
from pydantic import BaseModel, Field

from sastrike.config import LiveConfig
from sastrike.live.targets import LiveTarget

if TYPE_CHECKING:
    from sastrike.live.targets import LoginRecipe

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class SiteHurtError(RuntimeError):
    """The site looks hurt (repeated 5xx or a reply past the timeout); pause and ask the user.
    `record` is the request/reply that tripped it (already handed to the audit sink)."""

    def __init__(self, message: str, record: RequestRecord | None = None) -> None:
        super().__init__(message)
        self.record = record


class LoginError(RuntimeError):
    """Login to the target failed, or the login URL is off-origin."""


class VolumeCapError(RuntimeError):
    """This finding hit the per-finding request cap."""


class Decision(StrEnum):
    SENT = "sent"
    NEEDS_CONFIRM = "needs_confirm"
    BLOCKED = "blocked"


class PlannedRequest(BaseModel):
    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: bytes | None = None
    state_changing: bool = False
    destructive: bool = False


class RequestRecord(BaseModel):
    decision: Decision
    reason: str | None = None
    request: dict = Field(default_factory=dict)
    status: int | None = None
    response_headers: dict[str, str] | None = None
    response_body: str | None = None
    elapsed_s: float | None = None


def _default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None)
    return [info[4][0] for info in infos]


class SafeLiveClient:
    def __init__(self, target: LiveTarget, cfg: LiveConfig, *,
                 transport: httpx.BaseTransport | None = None,
                 resolver: Callable[[str], list[str]] | None = None,
                 sleeper: Callable[[float], None] | None = None,
                 clock: Callable[[], float] | None = None) -> None:
        self.target = target
        self.cfg = cfg
        self._base = httpx.URL(target.url)
        self._client = httpx.Client(timeout=cfg.request_timeout_s, transport=transport,
                                    follow_redirects=False)
        self._resolver = resolver or _default_resolver
        self._sleep = sleeper or time.sleep
        self._clock = clock or time.monotonic
        self.sent_count = 0
        self._last_sent_at: float | None = None
        self._consecutive_5xx = 0

    def _same_origin(self, url: httpx.URL) -> bool:
        base = self._base
        return (url.scheme == base.scheme and (url.host or "").lower() == (base.host or "").lower()
                and (url.port or _default_port(url.scheme)) == (base.port or _default_port(base.scheme)))

    def classify(self, req: PlannedRequest) -> tuple[Decision, str | None]:
        url = httpx.URL(req.url)
        if not self._same_origin(url):
            return Decision.BLOCKED, "url is not the target origin"
        if req.destructive or req.method.upper() == "DELETE":
            return Decision.BLOCKED, "destructive request refused"
        if req.body is not None and len(req.body) > self.cfg.max_body_bytes:
            return Decision.BLOCKED, "request body over cap"
        if req.method.upper() not in SAFE_METHODS or req.state_changing:
            return Decision.NEEDS_CONFIRM, "state-changing request needs your OK"
        return Decision.SENT, None

    def _resolves_to_target(self, host: str) -> bool:
        # Best-effort pre-connect vetting of the resolved address, not a pin: httpx re-resolves
        # independently when it actually opens the socket, so this does not stop an attacker who
        # controls DNS and rebinds the name between this check and the connect.
        try:
            ips = self._resolver(host)
        except OSError:
            return False
        if not ips:
            return False
        try:
            addrs = [ipaddress.ip_address(ip) for ip in ips]
        except ValueError:
            return False
        # Link-local addresses (169.254.0.0/16, fe80::/10 — this covers the cloud metadata
        # endpoint) are refused for every target kind: no legitimate target resolves there.
        if any(addr.is_link_local for addr in addrs):
            return False
        # local targets must resolve to loopback (their expected address class); non-local
        # (staging/production) targets must never resolve to loopback (a real host cannot be
        # redirected onto the local machine). Private ranges (10.x/192.168.x/etc.) are
        # intentionally allowed for non-local targets, since the user's internal staging and
        # production hosts legitimately live on RFC1918 addresses.
        if self.target.kind == "local":
            return all(addr.is_loopback for addr in addrs)
        return all(not addr.is_loopback for addr in addrs)

    def login(self, recipe: LoginRecipe, username: str, password: str) -> None:
        url = httpx.URL(recipe.login_url)
        if not self._same_origin(url):
            raise LoginError("login_url is not the target origin")
        if not self._resolves_to_target(url.host or ""):
            raise LoginError("login host does not resolve to the target address")
        data = {recipe.username_field: username, recipe.password_field: password}
        try:
            resp = self._client.post(recipe.login_url, data=data)
        except httpx.HTTPError as e:  # network/transport failure
            raise LoginError(f"login request failed: {e}") from e
        ok = 200 <= resp.status_code < 400
        if recipe.success_cookie:
            ok = ok and recipe.success_cookie in self._client.cookies
        if recipe.success_redirect:
            loc = resp.headers.get("location", "")
            ok = ok and recipe.success_redirect in loc
        if not ok:
            raise LoginError(f"login did not succeed (status {resp.status_code})")

    def send(self, req: PlannedRequest, *, confirmed: bool = False,
             audit_sink: Callable[[RequestRecord], None] | None = None) -> RequestRecord:
        """Send one request through the gates. `audit_sink` receives the record of a request that
        trips SiteHurtError or times out BEFORE the exception is raised, so the offending request is
        always in the audit log. (Normal records are returned for the caller to audit.)"""
        decision, reason = self.classify(req)
        # When confirmed=True and the classify result is NEEDS_CONFIRM (state-changing), the caller
        # has already obtained user consent — treat it as SENT. BLOCKED is never overridden.
        if confirmed and decision is Decision.NEEDS_CONFIRM:
            decision = Decision.SENT
            reason = None
        record = RequestRecord(decision=decision, reason=reason,
                               request={"method": req.method.upper(), "url": req.url,
                                        "headers": req.headers})
        if decision is not Decision.SENT:
            return record
        url = httpx.URL(req.url)
        if not self._resolves_to_target(url.host or ""):
            record.decision = Decision.BLOCKED
            record.reason = "host does not resolve to the target address"
            return record
        if self.sent_count >= self.cfg.max_requests_per_finding:
            raise VolumeCapError(f"finding exceeded {self.cfg.max_requests_per_finding} requests")
        self._throttle()
        started = time.monotonic()
        try:
            with self._client.stream(req.method.upper(), req.url, headers=req.headers,
                                     content=req.body) as resp:
                body = _read_capped(resp, self.cfg.max_response_bytes)
        except ValueError:
            record.decision = Decision.BLOCKED
            record.reason = "response exceeded byte cap"
            return record
        except httpx.TimeoutException:
            # The request went out (or tried to): it counts against the volume cap and the rate
            # limit, and it is audited before the caller is told. The caller must pause (reason
            # `timeout`), never silently skip.
            record.reason = "timeout"
            record.elapsed_s = time.monotonic() - started
            self.sent_count += 1
            self._last_sent_at = self._clock()
            if audit_sink is not None:
                audit_sink(record)
            raise
        record.status = resp.status_code
        record.response_headers = dict(resp.headers)
        record.response_body = body.decode("utf-8", errors="ignore")
        record.elapsed_s = time.monotonic() - started
        self.sent_count += 1
        self._last_sent_at = self._clock()
        if resp.status_code >= 500:
            self._consecutive_5xx += 1
        else:
            self._consecutive_5xx = 0
        hurt: str | None = None
        if self._consecutive_5xx >= 3:
            hurt = "3 consecutive server errors"
        elif record.elapsed_s is not None and record.elapsed_s > self.cfg.request_timeout_s:
            hurt = "reply slower than the timeout"
        if hurt is not None:
            if audit_sink is not None:
                audit_sink(record)  # the offending request is on disk before anyone is told
            raise SiteHurtError(hurt, record)
        return record

    def _throttle(self) -> None:
        min_gap = 1.0 / self.cfg.requests_per_second
        if self._last_sent_at is None:
            return
        elapsed = self._clock() - self._last_sent_at
        if elapsed < min_gap:
            self._sleep(min_gap - elapsed)

    def reset_finding_counters(self) -> None:
        """Reset per-finding volume counters so each finding starts with a clean slate.
        Also clears the cookie jar so session cookies from one finding cannot leak into the next."""
        self.sent_count = 0
        self._last_sent_at = None
        self._consecutive_5xx = 0
        self._client.cookies.clear()

    def close(self) -> None:
        self._client.close()


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _read_capped(response: httpx.Response, cap: int) -> bytes:
    total, chunks = 0, []
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > cap:
            raise ValueError(f"response exceeded {cap} byte cap")
        chunks.append(chunk)
    return b"".join(chunks)
