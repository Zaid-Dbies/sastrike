"""Unit tests for blade.parse_blade_jsonl against RECORDED blade.php output (no Docker needed)."""

from __future__ import annotations

from php_test_helpers import FIXTURES_DIR

from sastrike.contracts.index import Stack
from sastrike.engine.php.blade import parse_blade_jsonl

LARAVEL_BLADE = FIXTURES_DIR / "laravel-sample.blade.jsonl"
POLYGLOT_BLADE = FIXTURES_DIR / "sample-polyglot.blade.jsonl"


def test_laravel_sample_view_symbol():
    parsed = parse_blade_jsonl(LARAVEL_BLADE, file_stack={}, primary_stack=Stack.PHP_LARAVEL)
    assert len(parsed.symbols) == 1
    view = parsed.symbols[0]
    assert view.name == "posts.show"
    assert view.qualified_name == "view:posts.show"
    assert view.attrs["includes"] == ["posts.partials.meta"]
    assert view.attrs["php_blocks"] == [16]


def test_laravel_sample_echo_taint():
    parsed = parse_blade_jsonl(LARAVEL_BLADE, file_stack={}, primary_stack=Stack.PHP_LARAVEL)
    raw = [t for t in parsed.taint_nodes if t.pattern_id == "blade.raw_echo"]
    assert len(raw) == 1
    assert raw[0].location.start_line == 8
    assert raw[0].confidence.value == "high"
    assert raw[0].attrs["cwe"] == "CWE-79"

    escaped = [t for t in parsed.taint_nodes if t.pattern_id == "blade.escaped_echo"]
    assert {t.location.start_line for t in escaped} == {5}

    script = [t for t in parsed.taint_nodes if t.pattern_id == "blade.script_echo"]
    assert len(script) == 1
    assert script[0].location.start_line == 13
    assert script[0].attrs["context"] == "js"
    assert script[0].confidence.value == "low"


def test_laravel_sample_php_block_taint():
    parsed = parse_blade_jsonl(LARAVEL_BLADE, file_stack={}, primary_stack=Stack.PHP_LARAVEL)
    php_blocks = [t for t in parsed.taint_nodes if t.pattern_id == "blade.php_block"]
    assert len(php_blocks) == 1
    assert php_blocks[0].location.start_line == 16


def test_polyglot_sample_blade():
    parsed = parse_blade_jsonl(POLYGLOT_BLADE, file_stack={}, primary_stack=Stack.PHP_LARAVEL)
    assert len(parsed.symbols) == 1
    assert parsed.symbols[0].name == "profile"
    raw = [t for t in parsed.taint_nodes if t.pattern_id == "blade.raw_echo"]
    assert raw and raw[0].location.start_line == 8
    escaped = [t for t in parsed.taint_nodes if t.pattern_id == "blade.escaped_echo"]
    assert {t.location.start_line for t in escaped} == {5, 10}
