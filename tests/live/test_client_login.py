import httpx
import pytest

from sastrike.config import LiveConfig
from sastrike.live.client import LoginError, PlannedRequest, SafeLiveClient
from sastrike.live.targets import LiveTarget, LoginRecipe


def _target():
    return LiveTarget(name="lab", url="http://127.0.0.1:8000", kind="local")


def _recipe():
    return LoginRecipe(login_url="http://127.0.0.1:8000/login", username_field="email",
                       password_field="password", success_cookie="session")


def test_login_sets_cookie_and_allows_followup(tmp_path):
    def handler(request):
        if request.url.path == "/login":
            return httpx.Response(302, headers={"location": "/dashboard",
                                                "set-cookie": "session=abc; Path=/"})
        # follow-up authed request sees the cookie
        assert "session=abc" in request.headers.get("cookie", "")
        return httpx.Response(200, text="secret area")
    c = SafeLiveClient(_target(), LiveConfig(), transport=httpx.MockTransport(handler),
                       resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)
    c.login(_recipe(), "u@x.io", "pw")
    rec = c.send(PlannedRequest(method="GET", url="http://127.0.0.1:8000/dashboard"))
    assert rec.status == 200


def test_login_failure_raises(tmp_path):
    def handler(request):
        return httpx.Response(401, text="bad creds")
    c = SafeLiveClient(_target(), LiveConfig(), transport=httpx.MockTransport(handler),
                       resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)
    with pytest.raises(LoginError):
        c.login(_recipe(), "u@x.io", "wrong")


def test_login_refuses_off_origin_login_url():
    bad = LoginRecipe(login_url="http://evil.example/login")
    c = SafeLiveClient(_target(), LiveConfig(), transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       resolver=lambda h: ["127.0.0.1"], sleeper=lambda s: None)
    with pytest.raises(LoginError):
        c.login(bad, "u", "p")
