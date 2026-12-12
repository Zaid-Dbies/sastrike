"""Psalm sometimes writes file paths as "../target/…" instead of "/target/…". Every place a path can
appear in its output has to be corrected, or one odd path makes the whole Psalm result unusable."""

from __future__ import annotations

import json
from pathlib import Path

from sastrike.engine.php.psalm import _normalize_sarif_uris


def _loc(uri: str) -> dict:
    return {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 3}}}


def test_paths_inside_taint_flows_and_related_locations_are_corrected_too(tmp_path: Path) -> None:
    doc = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "TaintedHtml",
                        "locations": [_loc("../target/public/test.php")],
                        "relatedLocations": [_loc("../../target/app/Http/A.php")],
                        "codeFlows": [
                            {"threadFlows": [{"locations": [{"location": _loc("../target/public/test.php")}, {"location": _loc("/target/app/B.php")}]}]}
                        ],
                    }
                ]
            }
        ]
    }
    path = tmp_path / "psalm.sarif"
    path.write_text(json.dumps(doc), encoding="utf-8")

    _normalize_sarif_uris(path)

    text = path.read_text(encoding="utf-8")
    assert "../target" not in text
    result = json.loads(text)["runs"][0]["results"][0]
    flow = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert flow[0]["location"]["physicalLocation"]["artifactLocation"]["uri"] == "file:///target/public/test.php"
    assert flow[1]["location"]["physicalLocation"]["artifactLocation"]["uri"] == "/target/app/B.php"  # already fine: untouched
    assert result["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "file:///target/app/Http/A.php"


def test_a_file_with_nothing_to_fix_is_left_byte_for_byte(tmp_path: Path) -> None:
    path = tmp_path / "psalm.sarif"
    original = json.dumps({"runs": [{"results": [{"locations": [_loc("/target/app/A.php")]}]}]}, indent=3)
    path.write_text(original, encoding="utf-8")
    _normalize_sarif_uris(path)
    assert path.read_text(encoding="utf-8") == original


def test_unreadable_or_malformed_output_is_left_alone(tmp_path: Path) -> None:
    path = tmp_path / "psalm.sarif"
    path.write_text("{not json", encoding="utf-8")
    _normalize_sarif_uris(path)
    assert path.read_text(encoding="utf-8") == "{not json"
    _normalize_sarif_uris(tmp_path / "missing.sarif")
