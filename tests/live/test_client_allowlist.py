import httpx

from sastrike.config import LiveConfig
from sastrike.live.client import Decision, PlannedRequest, SafeLiveClient
from sastrike.live.targets import LiveTarget


def _target() -> LiveTarget:
    return LiveTarget(name="juice", url="http://127.0.0.1:3000", kind="local")


def _client(handler, resolver=None) -> SafeLiveClient:
    return SafeLiveClient(_target(), LiveConfig(), transport=httpx.MockTransport(handler),
                          resolver=resolver or (lambda host: ["127.0.0.1"]))


def test_get_on_target_host_is_sent():
    def handler(request):
        return httpx.Response(200, text="ok")
    rec = _client(handler).send(PlannedRequest(method="GET", url="http://127.0.0.1:3000/rest/products"))
    assert rec.decision is Decision.SENT
    assert rec.status == 200


def test_other_host_is_blocked():
    rec = _client(lambda r: httpx.Response(200)).send(
        PlannedRequest(method="GET", url="http://evil.example/x"))
    assert rec.decision is Decision.BLOCKED
    assert rec.status is None


def test_post_needs_confirm_and_is_not_sent():
    sent = []
    def handler(request):
        sent.append(request)
        return httpx.Response(200)
    rec = _client(handler).send(PlannedRequest(method="POST", url="http://127.0.0.1:3000/api/x"))
    assert rec.decision is Decision.NEEDS_CONFIRM
    assert sent == []


def test_delete_is_hard_blocked():
    rec = _client(lambda r: httpx.Response(200)).send(
        PlannedRequest(method="DELETE", url="http://127.0.0.1:3000/api/x"))
    assert rec.decision is Decision.BLOCKED


def test_oversized_body_blocked():
    big = b"x" * (64 * 1024 + 1)
    rec = _client(lambda r: httpx.Response(200)).send(
        PlannedRequest(method="POST", url="http://127.0.0.1:3000/x", body=big))
    assert rec.decision is Decision.BLOCKED


def test_cross_host_redirect_recorded_not_followed():
    def handler(request):
        return httpx.Response(302, headers={"location": "http://evil.example/"})
    rec = _client(handler).send(PlannedRequest(method="GET", url="http://127.0.0.1:3000/go"))
    assert rec.decision is Decision.SENT
    assert rec.status == 302  # recorded, not chased


def test_host_resolving_to_nonmatching_ip_blocked():
    # hostname resolves somewhere that is not the target's loopback -> refuse
    c = SafeLiveClient(LiveTarget(name="t", url="http://myhost.local:3000", kind="local"),
                       LiveConfig(), transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       resolver=lambda host: ["10.0.0.5"])
    rec = c.send(PlannedRequest(method="GET", url="http://myhost.local:3000/x"))
    assert rec.decision is Decision.BLOCKED


def test_link_local_metadata_address_blocked_for_remote_target():
    # a staging/production hostname that resolves to the cloud metadata endpoint must be
    # refused regardless of target kind -- link-local is never a legitimate destination.
    sent = []
    def handler(request):
        sent.append(request)
        return httpx.Response(200)
    c = SafeLiveClient(LiveTarget(name="stg", url="http://myhost.example:3000", kind="staging"),
                       LiveConfig(), transport=httpx.MockTransport(handler),
                       resolver=lambda host: ["169.254.169.254"])
    rec = c.send(PlannedRequest(method="GET", url="http://myhost.example:3000/x"))
    assert rec.decision is Decision.BLOCKED
    assert sent == []


def test_oversized_response_blocked_not_raised():
    def handler(request):
        return httpx.Response(200, content=b"x" * 100)
    cfg = LiveConfig(max_response_bytes=10)
    c = SafeLiveClient(_target(), cfg, transport=httpx.MockTransport(handler),
                       resolver=lambda host: ["127.0.0.1"])
    rec = c.send(PlannedRequest(method="GET", url="http://127.0.0.1:3000/x"))
    assert rec.decision is Decision.BLOCKED
    assert rec.reason == "response exceeded byte cap"
