"""The scan list's per-scan summary and the shareable HTML report."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from test_dashboard import BASE_URL, RUN_ID, _app, _client, _write_finished_run

def _parse(page: str) -> tuple[set[str], set[str]]:
    """Every element name and every attribute name actually present in the page, as a browser would see them."""
    from html.parser import HTMLParser

    tags: set[str] = set()
    attrs: set[str] = set()

    class Collector(HTMLParser):
        def handle_starttag(self, tag, attributes):
            tags.add(tag)
            attrs.update(name for name, _ in attributes)

    Collector().feed(page)
    return tags, attrs


HOSTILE = '<img src=x onerror=alert(1)> "quoted" & title'


def _finding(fid: str, severity: str, *, engine: str = "opengrep", status: str = "approved", fp: str | None = None,
             title: str | None = None, path: str = "app/a.php", category: str = "sqli", dup: str | None = None) -> dict:
    return {
        "id": fid, "fingerprint": fp or f"fp-{fid}", "engine": engine, "severity": severity, "status": status,
        "title": title or f"title {fid}", "description": f"description of {fid}", "category": category, "cwe": "CWE-89",
        "confidence": "high", "snippet": "$x = $_GET['q']; <b>not markup</b>", "duplicate_of": dup,
        "location": {"path": path, "start_line": 7}, "corroborated_by": [],
    }


def _seed(run_dir: Path, findings: list[dict], spend: float = 1.25) -> None:
    (run_dir / "findings.jsonl").write_text("\n".join(json.dumps(f) for f in findings) + "\n", encoding="utf-8")
    (run_dir / "spend.jsonl").write_text(json.dumps({"agent": "sast", "phase": "ai-sast", "usd": spend}) + "\n", encoding="utf-8")


def test_scan_list_carries_counts_by_severity_and_spend(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    run_dir = _write_finished_run(tmp_path / "runs")
    _seed(run_dir, [
        _finding("a", "critical"),
        _finding("b", "high"),
        _finding("b2", "high", engine="ai-sast", fp="fp-b"),          # same bug as b: counted once
        _finding("c", "high", status="rejected"),                    # rejected: not counted
        _finding("d", "low", dup="fp-a"),                            # duplicate: not counted
        _finding("e", "medium", engine="sca", status="validated"),
    ])
    row = _client(app).get("/api/runs").json()[0]
    assert row["counts"] == {"critical": 1, "high": 1, "medium": 1, "low": 0, "info": 0}
    assert row["findings_total"] == 3
    assert row["spent_usd"] == 1.25


def test_scan_list_counts_are_zero_for_a_scan_with_no_findings(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    _write_finished_run(tmp_path / "runs")
    row = _client(app).get("/api/runs").json()[0]
    assert row["findings_total"] == 0 and row["spent_usd"] == 0 and sum(row["counts"].values()) == 0


def test_share_report_is_a_self_contained_page_with_no_script_and_no_local_paths(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    run_dir = _write_finished_run(tmp_path / "runs")
    manifest = json.loads((run_dir / "manifest.json").read_text())
    manifest["target_root"] = "/Users/someone/secret/place/sample"
    (run_dir / "manifest.json").write_text(json.dumps(manifest))
    _seed(run_dir, [
        _finding("a", "critical", title=HOSTILE),
        _finding("b", "high", engine="opengrep"),
        _finding("b2", "high", engine="ai-sast", fp="fp-b"),
        _finding("dep", "medium", engine="sca", status="validated", path="composer.lock", category="dependency"),
        _finding("gone", "high", status="rejected", title="rejected thing"),
    ])
    resp = _client(app).get(f"/api/runs/{RUN_ID}/share")
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("text/html")
    assert "attachment" in resp.headers["content-disposition"] and ".html" in resp.headers["content-disposition"]
    page = resp.text
    assert page.lstrip().lower().startswith("<!doctype html>")
    assert "sample" in page and "Sastrike" in page
    # hostile text from scanned code is shown as text, never as markup
    assert "<img src=x" not in page and "&lt;img src=x onerror=alert(1)&gt;" in page
    assert "<b>not markup</b>" not in page and "&lt;b&gt;not markup&lt;/b&gt;" in page
    # nothing active, nothing fetched from anywhere, nothing about this machine
    tags, attrs = _parse(page)
    assert not ({"script", "iframe", "link", "img", "object", "embed", "form", "base"} & tags), tags
    assert not [a for a in attrs if a.startswith("on") or a in ("href", "src", "srcdoc", "action")], attrs
    lowered = page.lower()
    assert "javascript:" not in lowered and "@import" not in lowered
    assert "http://" not in lowered and "https://" not in lowered and "url(//" not in lowered  # nothing is fetched
    assert "/Users/" not in page and "secret/place" not in page
    # both engines are credited for the bug they both found, and it is listed once
    assert "ai-sast, opengrep" in page and page.count("title b") == 1
    assert "rejected thing" not in page
    assert "composer.lock" in page
    assert "does not prove" in page  # the honest limit travels with the report


def test_share_report_needs_token_and_a_real_run(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    _write_finished_run(tmp_path / "runs")
    assert TestClient(app, base_url=BASE_URL).get(f"/api/runs/{RUN_ID}/share").status_code == 401
    assert _client(app).get("/api/runs/not-a-run/share").status_code == 404
    assert _client(app).get("/api/runs/20260101-000000-111111/share").status_code == 404
