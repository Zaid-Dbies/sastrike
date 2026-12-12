"""Free rule gate: a candidate Opengrep rule is run ONLY over the answer-key targets covering its
language; any finding on a decoy (`is_vulnerable: false`) location fails it. Unit tests use a fake
`runner` that writes a canned SARIF; one real-binary test runs only if Opengrep is already installed."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from sastrike.kb import rulegate
from sastrike.kb.rulegate import ANSWER_KEY_TARGETS
from sastrike.kb.rulegate import test_rule as gate_rule

LAB = ANSWER_KEY_TARGETS["lab-laravel"]

PHP_RULE = """
rules:
  - id: sastrike.research.test-php
    languages: [php]
    severity: ERROR
    message: test
    pattern-regex: "where\\\\('title', 'like'"
"""

RUBY_RULE = """
rules:
  - id: sastrike.research.test-ruby
    languages: [ruby]
    severity: ERROR
    message: test
    pattern: foo()
"""


def _sarif(target_root: Path, hits: list[tuple[str, int]], rule_id: str = "sastrike.research.test-php") -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "opengrep", "rules": [{"id": rule_id}]}},
                "results": [
                    {
                        "ruleId": rule_id,
                        "message": {"text": "test"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": str(target_root / path)},
                                    "region": {"startLine": line, "endLine": line},
                                }
                            }
                        ],
                    }
                    for path, line in hits
                ],
            }
        ],
    }


class FakeRunner:
    def __init__(self, hits=(), returncode=0, raise_exc=None, write=True, rule_id="sastrike.research.test-php"):
        self.rule_id = rule_id
        self.hits = list(hits)
        self.returncode = returncode
        self.raise_exc = raise_exc
        self.write = write
        self.calls: list[list[str]] = []
        self.kwargs: list[dict] = []

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        self.kwargs.append(kwargs)
        if self.raise_exc is not None:
            raise self.raise_exc
        out = Path(next(a for a in cmd if a.startswith("--output="))[len("--output=") :])
        target_root = Path(cmd[-1])
        if self.write:
            out.write_text(json.dumps(_sarif(target_root, self.hits, self.rule_id)), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, self.returncode, stdout="", stderr="boom")


FAKE_BIN = Path("/nonexistent/opengrep")
















def test_no_binary_fails():
    result = gate_rule(PHP_RULE, binary=None, runner=FakeRunner())
    assert result.passed is False
    assert result.reason == "opengrep not installed — cannot test"


def test_no_answer_key_for_language():
    runner = FakeRunner()
    result = gate_rule(RUBY_RULE, binary=FAKE_BIN, runner=runner)
    assert result.passed is False
    assert result.reason.startswith("no answer key covers")
    assert "ruby" in result.reason
    assert runner.calls == []


def test_invalid_yaml_fails():
    result = gate_rule("rules: [", binary=FAKE_BIN, runner=FakeRunner())
    assert result.passed is False






# ------------------------------------------------ every declared language needs a tested key with decoys


def _write_key(key_dir: Path, entries: list[dict]) -> Path:
    key_dir.mkdir(parents=True, exist_ok=True)
    (key_dir / "GROUND-TRUTH.yaml").write_text(
        __import__("yaml").safe_dump({"target": key_dir.name, "entries": entries}), encoding="utf-8"
    )
    return key_dir


def _entry(eid: str, file: str, *, vulnerable: bool, category: str = "xss-reflected") -> dict:
    return {"id": eid, "is_vulnerable": vulnerable, "category": category, "file": file, "lines": [5, 5]}




def test_js_only_rule_fails_when_no_tested_key_has_a_js_decoy(monkeypatch, tmp_path):
    key = _write_key(tmp_path / "js-key", [_entry("JS-1", "src/a.js", vulnerable=True)])
    monkeypatch.setattr(rulegate, "ANSWER_KEY_TARGETS", {"js-key": key})
    rule = RUBY_RULE.replace("[ruby]", "[javascript]")
    result = gate_rule(rule, binary=FAKE_BIN, runner=FakeRunner())
    assert result.targets_tested == ["js-key"]
    assert result.passed is False
    assert "cannot test javascript: no answer key with decoys for it" in result.reason


def test_php_js_rule_fails_if_only_php_has_decoys(monkeypatch, tmp_path):
    """A multi-language rule may not pass on its PHP half alone."""
    key = _write_key(tmp_path / "mixed", [
        _entry("M-1", "app/a.php", vulnerable=True, category="sqli"),
        _entry("M-2", "app/b.php", vulnerable=False, category="sqli"),
        _entry("M-3", "web/c.jsx", vulnerable=True),
    ])
    monkeypatch.setattr(rulegate, "ANSWER_KEY_TARGETS", {"mixed": key})
    rule = PHP_RULE.replace("[php]", "[php, javascript]")
    result = gate_rule(rule, binary=FAKE_BIN, runner=FakeRunner())
    assert result.passed is False
    assert "cannot test javascript" in result.reason
    assert "php" not in result.reason.split(":")[0]










# ------------------------------------------------------------------ same-category decoys




def test_category_family_counts_not_just_the_exact_label(monkeypatch, tmp_path):
    key = _write_key(tmp_path / "k", [_entry("K-1", "a.php", vulnerable=False, category="nosql")])
    monkeypatch.setattr(rulegate, "ANSWER_KEY_TARGETS", {"k": key})
    result = gate_rule(PHP_RULE, binary=FAKE_BIN, runner=FakeRunner(), category="sqli")  # same family
    assert result.passed is True, result.reason


