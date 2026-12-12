"""Append-only, secret-redacted log of every live request/reply, under runs/<id>/live/. Cookie,
Set-Cookie and Authorization values are masked to **** before anything is written; all other text
runs through the redactor so credentials embedded in bodies never land on disk."""
from __future__ import annotations

import json
from pathlib import Path

from sastrike.live.client import RequestRecord
from sastrike.redaction import Redactor

_MASK = "****"
_SENSITIVE = frozenset({"cookie", "set-cookie", "authorization"})


def redact_headers(headers: dict[str, str], redactor: Redactor, *, path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() in _SENSITIVE:
            out[key] = _MASK
        else:
            out[key] = redactor.redact_text(value, path=path).redacted_text
    return out


class LiveAudit:
    def __init__(self, run_dir: Path, redactor: Redactor) -> None:
        self._dir = run_dir / "live"
        self._dir.mkdir(parents=True, exist_ok=True)
        self._redactor = redactor
        self._fh = (self._dir / "requests.jsonl").open("a", encoding="utf-8")

    def write(self, finding_fingerprint: str, record: RequestRecord) -> None:
        req = dict(record.request)
        req_headers = req.get("headers", {})
        req["headers"] = redact_headers(req_headers, self._redactor, path="live/request")
        req_url = req.get("url")
        if req_url:
            req["url"] = self._redactor.redact_text(req_url, path="live/request").redacted_text
        resp_headers = (redact_headers(record.response_headers, self._redactor, path="live/response")
                        if record.response_headers else None)
        body = (self._redactor.redact_text(record.response_body, path="live/response").redacted_text
                if record.response_body else None)
        line = {
            "fingerprint": finding_fingerprint,
            "decision": record.decision.value,
            "reason": record.reason,
            "request": req,
            "status": record.status,
            "response_headers": resp_headers,
            "response_body": body,
            "elapsed_s": record.elapsed_s,
        }
        self._fh.write(json.dumps(line, ensure_ascii=False) + "\n")
        self._fh.flush()

    def log(self, finding_fingerprint: str, kind: str, **fields: object) -> None:
        """One non-HTTP event line (e.g. a Nuclei run). Every string value runs through the redactor;
        callers must never pass cookies/tokens, this is the backstop."""
        line: dict[str, object] = {"fingerprint": finding_fingerprint, "kind": kind}
        for key, value in fields.items():
            if isinstance(value, str):
                value = self._redactor.redact_text(value, path="live/event").redacted_text
            line[key] = value
        self._fh.write(json.dumps(line, ensure_ascii=False) + "\n")
        self._fh.flush()

    def verdict_path(self, finding_fingerprint: str) -> Path:
        return self._dir / f"{finding_fingerprint}.json"

    def close(self) -> None:
        self._fh.close()
