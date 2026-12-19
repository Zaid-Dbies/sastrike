"""Checks on the shipped front-end files themselves. The page shows text that comes from scanned code and
from the model, so the rules that keep that text from becoming markup are enforced here, on the source."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from test_dashboard import _app, _client

from sastrike.dashboard.server import STATIC_DIR

JS_FILES = sorted(p.name for p in STATIC_DIR.glob("*.js"))
EXPECTED_JS = {
    "api.js", "dom.js", "router.js", "account.js", "setup.js", "home.js", "new.js", "estimate.js",
    "live.js", "findings.js", "review.js", "results.js",
}


def _read(name: str) -> str:
    return (STATIC_DIR / name).read_text(encoding="utf-8")


def _code(name: str) -> str:
    """The file with // and /* */ comments removed, so a rule about code is not tripped by prose."""
    text = re.sub(r"/\*.*?\*/", "", _read(name), flags=re.DOTALL)
    return re.sub(r"(?m)^\s*//.*$", "", text)


def test_the_expected_modules_exist_and_the_old_single_file_is_gone() -> None:
    assert EXPECTED_JS <= set(JS_FILES)
    assert "app.js" not in JS_FILES


@pytest.mark.parametrize("name", sorted(EXPECTED_JS))
def test_no_html_injection_sinks_in_any_script(name: str) -> None:
    code = _code(name)
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "srcdoc"):
        assert sink not in code, f"{name} uses {sink}"


def test_index_loads_one_module_and_nothing_from_the_internet() -> None:
    html = _read("index.html")
    assert '<script type="module" src="/static/router.js"></script>' in html
    assert "Sastrike" in html
    for name in ["index.html", "style.css", *sorted(EXPECTED_JS)]:
        text = _read(name)
        assert "http://" not in text and "https://" not in text and "//cdn" not in text, name
        assert "@import" not in text, name


@pytest.mark.parametrize("name", sorted(EXPECTED_JS))
def test_every_request_goes_through_api_js(name: str) -> None:
    code = _code(name)
    if name != "api.js":
        assert "fetch(" not in code and "XMLHttpRequest" not in code, name
    if name != "live.js":
        assert "new WebSocket(" not in code, name


def test_api_js_sends_the_token_on_every_call() -> None:
    code = _code("api.js")
    assert "X-Sastrike-Token" in code and "/api/session" in code
    assert 'credentials: "same-origin"' in code


def test_fixed_copy() -> None:
    assert "Start scan — estimated $" in _read("estimate.js")
    assert "Check the key (costs a fraction of a cent)" in _read("setup.js")
    assert "This protects the page on this computer. It does not encrypt your files." in _read("account.js")
    assert "Runs on this computer only" in _read("account.js")


@pytest.mark.parametrize("name", ["results.js", "findings.js", "review.js"])
def test_no_safety_verdict_words_in_results(name: str) -> None:
    """The UI shows findings and coverage. It never tells the user their code is secure, safe or clean."""
    words = re.findall(r"[a-z]+", re.sub(r"[A-Za-z]+\(", " ", _read(name).lower()))
    assert not ({"secure", "safe", "clean"} & set(words)), name


def test_nothing_from_the_other_project_is_named() -> None:
    for path in STATIC_DIR.iterdir():
        if path.is_file():
            other_project = "novel" + "sec"  # spelled in two parts so this file does not contain the name either
            assert other_project not in path.read_text(encoding="utf-8", errors="ignore").lower(), path.name


def test_palette_is_black_and_red() -> None:
    css = _read("style.css").lower()
    assert "#e10600" in css and "#0a0a0b" in css
    for purple in ("#8b44c0", "#cc0060", "#f40034"):
        assert purple not in css


def test_motion_can_be_switched_off() -> None:
    assert "prefers-reduced-motion" in _read("style.css")


def test_memory_label_and_hidden_count_are_still_rendered() -> None:
    code = _read("findings.js")
    assert "function memoryLabel(" in code and "hidden by memory" in code
    assert "you rejected this on" in code


def test_a_failed_approval_is_shown_to_the_user() -> None:
    code = _read("review.js")
    start = code.index("async function decide(")
    body = code[start : code.index("\n}\n", start)]
    assert "catch" in body and "showError(" in body


def test_all_static_files_are_served_as_scripts(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    client = _client(app)
    for name in sorted(EXPECTED_JS):
        resp = client.get(f"/static/{name}")
        assert resp.status_code == 200, name
        assert "javascript" in resp.headers["content-type"], name
    assert client.get("/static/style.css").status_code == 200


def test_page_sets_a_content_security_policy(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    resp = _client(app).get("/")
    csp = resp.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("referrer-policy") == "no-referrer"


def test_logo_is_served_as_an_image_and_holds_no_script(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    resp = _client(app).get("/static/logo.svg")
    assert resp.status_code == 200 and "svg" in resp.headers["content-type"]
    svg = _read("logo.svg").lower()
    for bad in ("<script", "onload", "onclick", "javascript:", "<foreignobject", "href="):
        assert bad not in svg
    assert 'src="/static/logo.svg"' in _read("index.html")
    assert (STATIC_DIR.parents[3] / "docs" / "logo.svg").read_text(encoding="utf-8") == _read("logo.svg")


def test_estimate_screen_warns_when_a_php_project_is_scanned_without_docker() -> None:
    """Without Docker the PHP engines are skipped, no routes are mapped, and the AI review has almost
    nothing to work from. The user must be told before paying for the scan, not find out from the results."""
    code = _read("estimate.js")
    assert "/api/setup" in code
    assert "Docker is not running" in code and "PHP" in code


def test_typing_on_the_new_scan_screen_does_not_rebuild_the_page() -> None:
    """A field that is taken out of the page and put back loses the cursor. The folder path and the
    "Other" spending limit were rebuilt on every keystroke, so each letter needed another click."""
    code = _code("new.js")
    handlers = [part.split("\n  });", 1)[0].split("\n", 1) for part in code.split('.addEventListener("input",')[1:]]
    typed = [first if first.rstrip().endswith(");") else first + "\n" + rest[0] for first, *rest in handlers]
    assert len(typed) >= 2, "the folder path and the Other limit both react to typing"
    for body in typed:
        assert "render(" not in body and "refresh(" not in body and "replace(" not in body, body


def test_typing_on_the_setup_screen_does_not_rebuild_the_page() -> None:
    """The model, price and Auditor boxes only switch other boxes on and off while they are typed in."""
    code = _code("setup.js")
    handlers = [part.split("\n", 1)[0] for part in code.split('.addEventListener("input",')[1:]]
    assert len(handlers) >= 2, "the model box and the Auditor model box both react to typing"
    for first_line in handlers:
        assert first_line.strip() == "showPriceBoxes);", first_line
    body = code.split("function showPriceBoxes() {", 1)[1].split("\n    }", 1)[0]
    assert "render(" not in body and "replace(" not in body and "load(" not in body, body


def test_the_folder_option_is_built_once_and_only_relabelled_for_docker() -> None:
    """When the list of shared folders arrives, the folder box must stay where it is: it may already
    be in use."""
    code = _code("new.js")
    shown = code.split("function showShared(shared) {", 1)[1].split("\n  }\n", 1)[0]
    assert "replace(projectRow)" in shown and "replace(sourceBody" not in shown and "refresh(" not in shown

