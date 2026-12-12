from __future__ import annotations

from pathlib import Path

from sastrike.contracts.index import Stack
from sastrike.target.stack_detect import detect_stacks

FIXTURE = Path(__file__).parent / "fixtures" / "sample-polyglot"


def _by_stack_root(detections, stack, root):
    for d in detections:
        if d.stack == stack and d.root == root:
            return d
    return None


def test_detects_laravel_at_root():
    detections = detect_stacks(FIXTURE)
    laravel = _by_stack_root(detections, Stack.PHP_LARAVEL, ".")
    assert laravel is not None
    assert laravel.version == "^11.0"
    assert any("laravel/framework" in e for e in laravel.evidence)
    assert any("artisan" in e for e in laravel.evidence)


def test_detects_react_in_frontend_subdir():
    detections = detect_stacks(FIXTURE)
    react = _by_stack_root(detections, Stack.JS_REACT, "frontend")
    assert react is not None
    assert react.version == "^18.2.0"
    assert any("react" in e for e in react.evidence)


def test_detects_python_flask_at_root():
    detections = detect_stacks(FIXTURE)
    flask = _by_stack_root(detections, Stack.PYTHON_FLASK, ".")
    assert flask is not None
    assert any("flask" in e.lower() for e in flask.evidence)


def test_does_not_descend_into_vendor_or_node_modules():
    detections = detect_stacks(FIXTURE)
    for d in detections:
        assert "vendor" not in d.root
        assert "node_modules" not in d.root


def test_multiple_stacks_expected():
    detections = detect_stacks(FIXTURE)
    stacks = {d.stack for d in detections}
    assert Stack.PHP_LARAVEL in stacks
    assert Stack.JS_REACT in stacks
    assert Stack.PYTHON_FLASK in stacks


def test_deterministic_ordering():
    d1 = detect_stacks(FIXTURE)
    d2 = detect_stacks(FIXTURE)
    assert [(d.stack, d.root) for d in d1] == [(d.stack, d.root) for d in d2]


def test_php_generic_without_laravel(tmp_path):
    (tmp_path / "composer.json").write_text('{"require": {"php": "^8.0"}}', encoding="utf-8")
    detections = detect_stacks(tmp_path)
    assert len(detections) == 1
    assert detections[0].stack == Stack.PHP_GENERIC


def test_js_node_express(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "^4.0.0"}}', encoding="utf-8")
    detections = detect_stacks(tmp_path)
    assert len(detections) == 1
    assert detections[0].stack == Stack.JS_NODE


def test_django_via_manage_py(tmp_path):
    (tmp_path / "manage.py").write_text("#!/usr/bin/env python\n", encoding="utf-8")
    detections = detect_stacks(tmp_path)
    assert len(detections) == 1
    assert detections[0].stack == Stack.PYTHON_DJANGO
    assert "manage.py" in detections[0].evidence
