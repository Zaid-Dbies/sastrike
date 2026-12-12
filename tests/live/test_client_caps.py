import httpx
import pytest

from sastrike.config import LiveConfig
from sastrike.live.client import (
    Decision,
    PlannedRequest,
    SafeLiveClient,
    SiteHurtError,
    VolumeCapError,
)
from sastrike.live.targets import LiveTarget


def _target():
    return LiveTarget(name="t", url="http://127.0.0.1:3000", kind="local")


def test_volume_cap_raises_after_limit():
    c = SafeLiveClient(_target(), LiveConfig(max_requests_per_finding=2),
                       transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)
    req = PlannedRequest(method="GET", url="http://127.0.0.1:3000/x")
    c.send(req); c.send(req)
    with pytest.raises(VolumeCapError):
        c.send(req)


def test_three_consecutive_5xx_trips_site_hurt():
    c = SafeLiveClient(_target(), LiveConfig(),
                       transport=httpx.MockTransport(lambda r: httpx.Response(500)),
                       resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)
    req = PlannedRequest(method="GET", url="http://127.0.0.1:3000/x")
    c.send(req); c.send(req)
    with pytest.raises(SiteHurtError):
        c.send(req)


def test_rate_limit_sleeps_between_requests():
    slept = []
    ticks = iter([0.0, 0.0, 0.0, 0.0, 0.0, 0.0])  # clock stays put -> full gap must be slept
    c = SafeLiveClient(_target(), LiveConfig(requests_per_second=2.0),
                       transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       resolver=lambda h: ["127.0.0.1"],
                       sleeper=slept.append, clock=lambda: next(ticks))
    req = PlannedRequest(method="GET", url="http://127.0.0.1:3000/x")
    c.send(req); c.send(req)
    assert any(abs(s - 0.5) < 1e-6 for s in slept)  # 1/2 s minimum gap enforced


def test_confirmed_true_sends_post():
    """confirmed=True on a NEEDS_CONFIRM (state-changing POST) should actually send the request."""
    sent = []
    def handler(r):
        sent.append(r)
        return httpx.Response(200)
    c = SafeLiveClient(_target(), LiveConfig(),
                       transport=httpx.MockTransport(handler),
                       resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)
    req = PlannedRequest(method="POST", url="http://127.0.0.1:3000/action", state_changing=True)
    rec = c.send(req, confirmed=True)
    assert rec.decision is Decision.SENT
    assert rec.status == 200
    assert len(sent) == 1


def test_confirmed_true_still_refuses_delete():
    """confirmed=True must NOT override a BLOCKED decision (e.g. DELETE is always blocked)."""
    c = SafeLiveClient(_target(), LiveConfig(),
                       transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)
    req = PlannedRequest(method="DELETE", url="http://127.0.0.1:3000/item/1", destructive=True)
    rec = c.send(req, confirmed=True)
    assert rec.decision is Decision.BLOCKED


def test_reset_finding_counters_clears_cookies():
    """reset_finding_counters must clear the cookie jar to prevent session leakage between findings."""
    t = LiveTarget(name="t", url="http://127.0.0.1:3000", kind="local")
    c = SafeLiveClient(t, LiveConfig(),
                       transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)
    c._client.cookies.set("session", "abc123")
    c.reset_finding_counters()
    assert "session" not in c._client.cookies
