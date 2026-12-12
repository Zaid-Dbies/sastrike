import json

from fake_secrets import AWS_KEY

from sastrike.config import RedactionConfig
from sastrike.live.audit import LiveAudit
from sastrike.live.client import Decision, RequestRecord
from sastrike.redaction import Redactor


def _audit(tmp_path) -> LiveAudit:
    return LiveAudit(tmp_path, Redactor(RedactionConfig()))


def test_cookie_and_auth_headers_are_masked(tmp_path):
    rec = RequestRecord(
        decision=Decision.SENT, request={"method": "GET", "url": "http://127.0.0.1:3000/me",
        "headers": {"Cookie": "session=abc123", "Authorization": "Bearer xyz"}},
        status=200, response_headers={"Set-Cookie": "session=def456; HttpOnly"},
        response_body="hello", elapsed_s=0.1)
    a = _audit(tmp_path)
    a.write("fp1", rec)
    a.close()
    line = json.loads((tmp_path / "live" / "requests.jsonl").read_text().splitlines()[0])
    assert line["fingerprint"] == "fp1"
    assert line["request"]["headers"]["Cookie"] == "****"
    assert line["request"]["headers"]["Authorization"] == "****"
    assert line["response_headers"]["Set-Cookie"] == "****"
    assert "abc123" not in json.dumps(line)
    assert "def456" not in json.dumps(line)


def test_appends_one_line_per_write(tmp_path):
    a = _audit(tmp_path)
    rec = RequestRecord(decision=Decision.BLOCKED, reason="x", request={"method": "GET", "url": "u", "headers": {}})
    a.write("fp1", rec)
    a.write("fp1", rec)
    a.close()
    assert len((tmp_path / "live" / "requests.jsonl").read_text().splitlines()) == 2


def test_verdict_path(tmp_path):
    a = _audit(tmp_path)
    assert a.verdict_path("fp1") == tmp_path / "live" / "fp1.json"
    a.close()


# AWS-access-key-shaped string: matches the redactor's `aws_access_key` pattern
# (`AKIA[0-9A-Z]{16}`) exactly, so `Redactor(RedactionConfig())` redacts it with no
# surrounding quoting/key-name needed.
_SECRET = AWS_KEY


def test_secret_in_response_body_is_redacted(tmp_path):
    rec = RequestRecord(
        decision=Decision.SENT,
        request={"method": "GET", "url": "http://127.0.0.1:3000/me", "headers": {}},
        status=200, response_headers=None,
        response_body=f"here is a key {_SECRET} end", elapsed_s=0.1)
    a = _audit(tmp_path)
    a.write("fp1", rec)
    a.close()
    line = json.loads((tmp_path / "live" / "requests.jsonl").read_text().splitlines()[0])
    assert _SECRET not in json.dumps(line)
    assert _SECRET not in line["response_body"]


def test_secret_in_non_sensitive_request_header_is_redacted(tmp_path):
    rec = RequestRecord(
        decision=Decision.SENT,
        request={"method": "GET", "url": "http://127.0.0.1:3000/me",
                  "headers": {"X-Debug": _SECRET}},
        status=200, elapsed_s=0.1)
    a = _audit(tmp_path)
    a.write("fp1", rec)
    a.close()
    line = json.loads((tmp_path / "live" / "requests.jsonl").read_text().splitlines()[0])
    assert _SECRET not in json.dumps(line)
    assert "<REDACTED:aws_access_key:" in line["request"]["headers"]["X-Debug"]


def test_secret_in_request_url_is_redacted(tmp_path):
    rec = RequestRecord(
        decision=Decision.SENT,
        request={"method": "GET", "url": f"http://127.0.0.1:3000/reset?token={_SECRET}",
                  "headers": {}},
        status=200, elapsed_s=0.1)
    a = _audit(tmp_path)
    a.write("fp1", rec)
    a.close()
    line = json.loads((tmp_path / "live" / "requests.jsonl").read_text().splitlines()[0])
    assert _SECRET not in json.dumps(line)
    assert _SECRET not in line["request"]["url"]


def test_sensitive_header_masking_is_case_insensitive(tmp_path):
    rec = RequestRecord(
        decision=Decision.SENT,
        request={"method": "GET", "url": "http://127.0.0.1:3000/me",
                  "headers": {"cookie": "session=abc123", "AUTHORIZATION": "Bearer xyz"}})
    a = _audit(tmp_path)
    a.write("fp1", rec)
    a.close()
    line = json.loads((tmp_path / "live" / "requests.jsonl").read_text().splitlines()[0])
    assert line["request"]["headers"]["cookie"] == "****"
    assert line["request"]["headers"]["AUTHORIZATION"] == "****"
