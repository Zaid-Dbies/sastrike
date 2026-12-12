"""Per-file stack tags on engine findings; nested vendor excluded.

The bug (wrong stack tags; also "nested vendor/storage/tests are not excluded" and "first-party JS
may be dropped"): a polyglot
repo (Laravel + React) is scanned with ONE opengrep/osv-scanner invocation across every stack at once,
but `OpengrepAdapter.run`/`OsvAdapter.run` tagged EVERY finding with `ctx.stacks[0].stack` — the run's
first detected stack, not the file's own. In a repo where both stacks root at "." (the common monorepo
shape), sorting put 'js-react' before 'php-laravel', so PHP findings came out tagged 'js-react'.
Separately, `vendor/**`/`storage/**`/`tests/**` in config/sastrike.yaml were anchored at the target root,
so a nested app (`backend/vendor/`) went to the AI un-excluded.

No real opengrep/osv-scanner binaries: both are driven by a stub executable that copies a canned SARIF
file to wherever `--output`/`--output-file` points, exactly like tests/test_sca_two_advisories.py.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from sastrike.config import load_config
from sastrike.contracts.finding import Engine
from sastrike.contracts.index import ExclusionReason
from sastrike.engine.base import EngineContext
from sastrike.engine.opengrep import adapter as opengrep_adapter_module
from sastrike.engine.opengrep.adapter import OpengrepAdapter
from sastrike.engine.sca import osv as osv_mod
from sastrike.engine.sca.osv import OsvAdapter
from sastrike.target.analysis_set import build_analysis_set
from sastrike.target.loader import load_target
from sastrike.target.stack_detect import detect_stacks


def _make_fixture(root: Path) -> None:
    (root / "app" / "Http").mkdir(parents=True)
    (root / "resources" / "js").mkdir(parents=True)
    (root / "backend" / "vendor").mkdir(parents=True)

    (root / "composer.json").write_text(
        json.dumps({"require": {"laravel/framework": "^10.0"}}), encoding="utf-8",
    )
    (root / "artisan").write_text("#!/usr/bin/env php\n", encoding="utf-8")
    (root / "package.json").write_text(
        json.dumps({"dependencies": {"react": "^18.0.0"}}), encoding="utf-8",
    )
    (root / "composer.lock").write_text(json.dumps({"packages": []}), encoding="utf-8")
    (root / "package-lock.json").write_text(json.dumps({"packages": {}}), encoding="utf-8")

    (root / "app" / "Http" / "X.php").write_text(
        "<?php\nclass X {\n    public function handle($q) {\n        return db_query($q);\n    }\n}\n",
        encoding="utf-8",
    )
    (root / "resources" / "js" / "App.jsx").write_text(
        "export default function App() {\n  return <div>hi</div>;\n}\n", encoding="utf-8",
    )
    (root / "backend" / "vendor" / "lib.php").write_text("<?php\n// third-party\n", encoding="utf-8")


def _entry(entries, path):
    for e in entries:
        if e.path == path:
            return e
    raise AssertionError(f"no analysis-set entry for {path}")


@pytest.fixture()
def fixture_aset(tmp_path):
    target_root = tmp_path / "target"
    target_root.mkdir()
    _make_fixture(target_root)

    sastrike_cfg, _, _ = load_config()
    target = load_target(target_root)
    stacks = detect_stacks(target.root)
    aset = build_analysis_set(target, sastrike_cfg.analysis_set, stacks)
    return target, stacks, aset


# --------------------------------------------------------------------------------------- nested excludes


def test_nested_backend_vendor_excluded_with_reason_vendor(fixture_aset):
    _target, _stacks, aset = fixture_aset
    e = _entry(aset.entries, "backend/vendor/lib.php")
    assert e.included is False
    assert e.reason == ExclusionReason.VENDOR


def test_stacks_detected_with_js_react_sorting_before_php_laravel(fixture_aset):
    """The scenario that produced the bug: both stacks root at '.', and 'js-react' < 'php-laravel'
    alphabetically, so ctx.stacks[0].stack is 'js-react' even though most findings are PHP."""
    _target, stacks, _aset = fixture_aset
    assert [sd.stack.value for sd in stacks] == ["js-react", "php-laravel"]


# --------------------------------------------------------------------------------------- Opengrep


def _fake_opengrep(tmp_path: Path, sarif: dict) -> Path:
    sarif_file = tmp_path / "canned-opengrep.sarif"
    sarif_file.write_text(json.dumps(sarif), encoding="utf-8")
    script = tmp_path / "fake-opengrep"
    script.write_text(
        "#!/bin/sh\n"
        "out=\"\"\n"
        'for arg in "$@"; do\n'
        '  case "$arg" in\n'
        '    --output=*) out="${arg#--output=}" ;;\n'
        "  esac\n"
        "done\n"
        'if [ -n "$out" ]; then cp "' + str(sarif_file) + '" "$out"; fi\n'
        "exit 0\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


def _opengrep_result(rule_id: str, path: str, cwe_tag: str, message: str) -> dict:
    return {
        "ruleId": rule_id,
        "level": "warning",
        "message": {"text": message},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": path},
            "region": {"startLine": 1, "endLine": 1},
        }}],
        "properties": {"tags": [cwe_tag]},
    }


OPENGREP_SARIF = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "opengrep", "rules": [
            {"id": "php.sqli", "shortDescription": {"text": "SQL injection"},
             "properties": {"tags": ["external/cwe/cwe-89"]}},
            {"id": "js.xss", "shortDescription": {"text": "Reflected XSS"},
             "properties": {"tags": ["external/cwe/cwe-79"]}},
        ]}},
        "results": [
            _opengrep_result("php.sqli", "app/Http/X.php", "external/cwe/cwe-89", "tainted query"),
            _opengrep_result("js.xss", "resources/js/App.jsx", "external/cwe/cwe-79", "unescaped output"),
        ],
    }],
}


def _opengrep_ctx(tmp_path, target, stacks, aset) -> EngineContext:
    run_dir = tmp_path / "run"
    return EngineContext(
        run_id="test-run", target_root=target.root, run_dir=run_dir,
        out_dir=run_dir / "engines" / "opengrep", cache_dir=tmp_path / "cache", aset=aset,
        files=aset.entries, stacks=stacks, config={"timeout_s": 30, "jobs": 1}, docker={},
    )


@pytest.mark.asyncio
async def test_opengrep_findings_carry_stack_from_their_own_file(tmp_path, monkeypatch, fixture_aset):
    target, stacks, aset = fixture_aset
    fake = _fake_opengrep(tmp_path, OPENGREP_SARIF)

    monkeypatch.setattr(opengrep_adapter_module, "ensure_binary", lambda: fake)
    monkeypatch.setattr(opengrep_adapter_module, "ensure_rules", lambda: tmp_path)
    monkeypatch.setattr(opengrep_adapter_module, "opengrep_version_string", lambda b: "fake")
    monkeypatch.setattr(opengrep_adapter_module, "build_config_list", lambda **kwargs: [tmp_path])

    ctx = _opengrep_ctx(tmp_path, target, stacks, aset)
    result = await OpengrepAdapter().run(ctx)

    assert result.run.error is None, result.run.error
    assert len(result.findings) == 2

    by_path = {f.location.path: f for f in result.findings}
    assert by_path["app/Http/X.php"].engine == Engine.OPENGREP
    assert by_path["app/Http/X.php"].stack == "php-laravel"
    assert by_path["resources/js/App.jsx"].stack == "js-react"

    # the bug: both would otherwise carry ctx.stacks[0].stack == "js-react"
    assert by_path["app/Http/X.php"].stack != "js-react"


# --------------------------------------------------------------------------------------- SCA / osv-scanner


def _osv_result(rule_id: str, path: str, package: str, version: str, cwe_tag: str) -> dict:
    return {
        "ruleId": rule_id,
        "level": "warning",
        "message": {"text": f"Package '{package}@{version}' is vulnerable to '{rule_id}'."},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}}}],
        "properties": {"tags": [cwe_tag]},
    }


def _osv_rule(rule_id: str, summary: str) -> dict:
    return {
        "id": rule_id,
        "shortDescription": {"text": f"{rule_id}: {summary}"},
        "properties": {"security-severity": "7.5", "tags": ["external/cwe/cwe-1104"]},
    }


OSV_SARIF = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "osv-scanner", "rules": [
            _osv_rule("GHSA-php-example", "Vulnerable Laravel dependency"),
            _osv_rule("GHSA-js-example", "Vulnerable npm dependency"),
        ]}},
        "results": [
            _osv_result("GHSA-php-example", "composer.lock", "acme/php-pkg", "1.0.0", "external/cwe/cwe-1104"),
            _osv_result("GHSA-js-example", "package-lock.json", "acme-js-pkg", "2.0.0", "external/cwe/cwe-1104"),
        ],
    }],
}


def _fake_osv_scanner(tmp_path: Path, sarif: dict) -> Path:
    sarif_file = tmp_path / "canned-osv.sarif"
    sarif_file.write_text(json.dumps(sarif), encoding="utf-8")
    script = tmp_path / "fake-osv-scanner"
    script.write_text(
        "#!/bin/sh\n"
        'while [ $# -gt 0 ]; do\n'
        '  if [ "$1" = "--output-file" ]; then shift; cp "' + str(sarif_file) + '" "$1"; fi\n'
        "  shift\n"
        "done\n"
        "exit 0\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


def _osv_ctx(tmp_path, target, stacks, aset) -> EngineContext:
    run_dir = tmp_path / "run"
    return EngineContext(
        run_id="test-run", target_root=target.root, run_dir=run_dir,
        out_dir=run_dir / "engines" / "sca", cache_dir=tmp_path / "cache", aset=aset,
        files=aset.entries, stacks=stacks, config={"timeout_s": 30, "osv": {"enabled": True, "offline": True}},
        docker={},
    )


@pytest.mark.asyncio
async def test_sca_findings_carry_stack_from_their_own_lockfile(tmp_path, monkeypatch, fixture_aset):
    target, stacks, aset = fixture_aset
    fake = _fake_osv_scanner(tmp_path, OSV_SARIF)
    monkeypatch.setattr(osv_mod.shutil, "which", lambda name: str(fake))

    ctx = _osv_ctx(tmp_path, target, stacks, aset)
    result = await OsvAdapter().run(ctx)

    assert result.run.error is None, result.run.error
    assert len(result.findings) == 2

    by_path = {f.location.path: f for f in result.findings}
    assert by_path["composer.lock"].engine == Engine.SCA
    assert by_path["composer.lock"].stack == "php-laravel"
    assert by_path["package-lock.json"].stack == "js-react"
    assert by_path["composer.lock"].stack != "js-react"
