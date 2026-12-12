from __future__ import annotations

import json
from pathlib import Path

from sastrike.engine.js import patterns

PATTERNS_JSON = Path(__file__).parents[1] / "sidecars" / "ts-index" / "patterns.json"


def test_build_document_has_expected_shape():
    doc = patterns.build_document()
    assert set(doc) == {"sources", "sinks", "sanitizers", "guards", "http_methods", "route_handler_heuristics"}
    assert doc["sources"]
    assert doc["sinks"]
    assert doc["sanitizers"]
    assert doc["guards"]
    assert "get" in doc["http_methods"]
    assert "lib/" in doc["route_handler_heuristics"]["middleware_dirs"]
    assert "is" in doc["route_handler_heuristics"]["middleware_name_prefixes"]


def test_every_entry_has_a_valid_shape_and_role():
    doc = patterns.build_document()
    valid_shapes = {"member", "call", "assign", "jsx_attr", "prop"}
    for bucket, expected_role in [("sources", "source"), ("sinks", "sink"), ("sanitizers", "sanitizer"), ("guards", "guard")]:
        for entry in doc[bucket]:
            assert entry["shape"] in valid_shapes
            assert entry["role"] == expected_role
            assert entry["pattern_id"]
            assert entry["confidence"] in {"high", "medium", "low"}


def test_committed_patterns_json_matches_python_source_of_truth():
    committed = json.loads(PATTERNS_JSON.read_text(encoding="utf-8"))
    generated = patterns.build_document()
    assert committed == generated, (
        "sidecars/ts-index/patterns.json is stale -- regenerate with "
        "`uv run python -m sastrike.engine.js.patterns --emit > sidecars/ts-index/patterns.json`"
    )
