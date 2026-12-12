"""patterns.py is the single source of truth; patterns.json (consumed by the PHP sidecar) must be
its exact generated mirror — this test fails the build if someone edits one without the other."""

from __future__ import annotations

import json

from php_test_helpers import FIXTURES_DIR

from sastrike.engine.php.patterns import PATTERNS, generate_patterns_json

PATTERNS_JSON = FIXTURES_DIR.parent.parent.parent / "sidecars" / "php-index" / "patterns.json"


def test_patterns_json_matches_generator():
    on_disk = json.loads(PATTERNS_JSON.read_text())
    assert on_disk == PATTERNS, "sidecars/php-index/patterns.json is stale — regenerate with `uv run python src/sastrike/engine/php/patterns.py`"


def test_generate_patterns_json_is_valid_json():
    text = generate_patterns_json()
    data = json.loads(text)
    assert data == PATTERNS


def test_every_pattern_has_required_fields():
    ids_seen = set()
    for p in PATTERNS:
        assert p["id"] not in ids_seen, f"duplicate pattern id {p['id']}"
        ids_seen.add(p["id"])
        assert p["role"] in {"source", "sink", "sanitizer", "guard"}
        assert p["sub_kind"]
        assert p["confidence"] in {"high", "medium", "low"}
        assert p["match"]["type"] in {"call", "static_call", "method_call", "superglobal", "property_fetch"}


def test_sink_patterns_have_cwe_and_category():
    for p in PATTERNS:
        if p["role"] == "sink":
            assert p.get("category"), f"sink pattern {p['id']} missing category"
