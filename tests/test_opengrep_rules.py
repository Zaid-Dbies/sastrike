"""Validates every rule under rules/sastrike/{php,javascript,python} against its paired fixture in
tests/fixtures/opengrep/ (mapping recorded in tests/fixtures/opengrep/manifest.json by the rule-writing
process). Each fixture uses `ruleid:`/`ok:` comment annotations (semgrep/opengrep-test convention,
decoupled from opengrep's own `--test` co-location requirement since our fixtures live in tests/, not
next to the rule yaml): the line *after* a `# ruleid: <id>` comment must be flagged by that rule, and
the line after `# ok: <id>` must NOT be.

Skips (not fails) if the opengrep binary/rules aren't available in this environment — the rule content
itself is still exercised by CI wherever the binary is reachable.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from sastrike.engine.opengrep.install import InstallError, ensure_binary

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = REPO_ROOT / "tests" / "fixtures" / "opengrep" / "manifest.json"


def _load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _expected_lines(fixture_text: str, rule_id: str) -> tuple[set[int], set[int]]:
    """Returns (ruleid_lines, ok_lines): 1-based line numbers of the first real code line following each
    `ruleid: <rule_id>` / `ok: <rule_id>` annotation comment."""
    lines = fixture_text.splitlines()
    ruleid_lines: set[int] = set()
    ok_lines: set[int] = set()

    def _next_code_line(start_idx: int) -> int | None:
        for j in range(start_idx + 1, len(lines)):
            text = lines[j].strip()
            if not text:
                continue
            if any(marker in text for marker in ("ruleid:", "ok:", "todoruleid:")):
                continue
            return j + 1  # 1-based
        return None

    for i, line in enumerate(lines):
        if f"ruleid: {rule_id}" in line:
            n = _next_code_line(i)
            if n:
                ruleid_lines.add(n)
        elif f"ok: {rule_id}" in line:
            n = _next_code_line(i)
            if n:
                ok_lines.add(n)

    return ruleid_lines, ok_lines


def _run_opengrep(binary: Path, yaml_path: Path, fixture_path: Path, out_path: Path) -> list[dict]:
    cmd = [
        str(binary),
        "scan",
        "--sarif",
        f"--output={out_path}",
        "--disable-version-check",
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files",
        "--config",
        str(yaml_path),
        str(fixture_path),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode in (0, 1, 2), f"opengrep failed: {result.returncode}\n{result.stderr}"
    doc = json.loads(out_path.read_text(encoding="utf-8"))
    results = []
    for run in doc.get("runs", []):
        results.extend(run.get("results", []))
    return results


@pytest.fixture(scope="module")
def opengrep_binary():
    try:
        return ensure_binary()
    except InstallError as exc:
        pytest.skip(f"opengrep binary unavailable: {exc}")


def _manifest_items():
    if not MANIFEST_PATH.exists():
        return []
    return sorted(_load_manifest().items())


@pytest.mark.parametrize("rule_id,entry", _manifest_items())
def test_sastrike_rule_matches_fixture(rule_id, entry, opengrep_binary, tmp_path):
    yaml_path = REPO_ROOT / entry["yaml"]
    fixture_path = REPO_ROOT / entry["fixture"]
    assert yaml_path.exists(), f"missing rule file {yaml_path}"
    assert fixture_path.exists(), f"missing fixture {fixture_path}"

    ruleid_lines, ok_lines = _expected_lines(fixture_path.read_text(encoding="utf-8"), rule_id)
    assert ruleid_lines, f"{rule_id}: fixture has no 'ruleid:' annotations to test against"

    out_path = tmp_path / "out.sarif"
    results = _run_opengrep(opengrep_binary, yaml_path, fixture_path, out_path)

    matched_lines = {
        r["locations"][0]["physicalLocation"]["region"]["startLine"]
        for r in results
        if r.get("ruleId", "").endswith(rule_id)
    }

    missing = ruleid_lines - matched_lines
    unexpected = ok_lines & matched_lines
    assert not missing, f"{rule_id}: expected match(es) at line(s) {sorted(missing)} did not fire"
    assert not unexpected, f"{rule_id}: 'ok:' line(s) {sorted(unexpected)} incorrectly matched"


def test_manifest_covers_at_least_the_brief_minimums():
    items = dict(_manifest_items())
    php_rules = [r for r in items if r.startswith("sastrike.laravel.")]
    js_rules = [r for r in items if r.startswith("sastrike.javascript.")]
    py_rules = [r for r in items if r.startswith("sastrike.python.")]
    assert len(php_rules) >= 12, f"expected >=12 Laravel rules, found {len(php_rules)}"
    assert len(js_rules) >= 4, f"expected >=4 JS/React rules, found {len(js_rules)}"
    assert len(py_rules) >= 4, f"expected >=4 Python rules, found {len(py_rules)}"


def test_all_rule_yaml_files_are_valid_opengrep_config(opengrep_binary, tmp_path):
    rules_dir = REPO_ROOT / "rules" / "sastrike"
    out_path = tmp_path / "all.sarif"
    cmd = [
        str(opengrep_binary),
        "scan",
        "--sarif",
        f"--output={out_path}",
        "--disable-version-check",
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files",
        "--config",
        str(rules_dir),
        str(REPO_ROOT / "tests" / "fixtures" / "opengrep"),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode in (0, 1, 2), f"opengrep failed: {result.returncode}\n{result.stderr}"
    doc = json.loads(out_path.read_text(encoding="utf-8"))
    for run in doc.get("runs", []):
        for notif in run.get("invocations", [{}])[0].get("toolExecutionNotifications", []):
            pytest.fail(f"opengrep config error: {notif['descriptor']['id']}: {notif['message']['text']}")
        assert len(run["tool"]["driver"]["rules"]) >= 21


# ------------------------------------------------------------------ adopted rules in kb/rules/<stack>


def test_build_config_list_includes_kb_rules_only_with_yaml(tmp_path):
    from sastrike.contracts.index import Language
    from sastrike.engine.opengrep.rules import build_config_list

    sastrike_root = tmp_path / "sastrike"
    (sastrike_root / "php").mkdir(parents=True)
    kb_root = tmp_path / "kb_rules"
    (kb_root / "php").mkdir(parents=True)

    kwargs = {"present_languages": {Language.PHP}, "opengrep_rules_root": None, "sastrike_rules_root": sastrike_root}
    # empty dir -> not included
    assert build_config_list(**kwargs, kb_rules_root=kb_root) == [sastrike_root / "php"]
    # a non-yaml file alone -> still not included
    (kb_root / "php" / "notes.txt").write_text("x")
    assert build_config_list(**kwargs, kb_rules_root=kb_root) == [sastrike_root / "php"]
    # a yaml -> included right after the sastrike dir
    (kb_root / "php" / "chg-1.yaml").write_text("rules: []\n")
    assert build_config_list(**kwargs, kb_rules_root=kb_root) == [sastrike_root / "php", kb_root / "php"]
    # default (no kb root) is unchanged behaviour
    assert build_config_list(**kwargs) == [sastrike_root / "php"]
    # a stack not present in the target is never included
    (kb_root / "python").mkdir()
    (kb_root / "python" / "chg-2.yaml").write_text("rules: []\n")
    assert kb_root / "python" not in build_config_list(**kwargs, kb_rules_root=kb_root)
