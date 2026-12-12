from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, Stack
from sastrike.engine.base import EngineContext
from sastrike.engine.python.bandit import BanditScanner

ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"


@pytest.fixture(scope="module")
async def result():
    scanner = BanditScanner()
    ok, _reason = scanner.available()
    if not ok:
        pytest.skip("bandit not installed (uv sync --group engines)")
    p = ROOT / "scripts" / "tool.py"
    entry = AnalysisSetEntry(path="scripts/tool.py", size_bytes=p.stat().st_size, language=Language.PYTHON, stack=Stack.PYTHON_GENERIC, included=True, est_tokens=50)
    aset = AnalysisSet(
        target_root=str(ROOT), stacks=[], entries=[entry], included_files=1, included_bytes=50, included_tokens=50,
        excluded_files=0, excluded_by_reason={}, rules_source="test",
    )
    ctx = EngineContext(
        run_id="test", target_root=ROOT, run_dir=Path("/tmp/sastrike-test-bandit"),
        out_dir=Path("/tmp/sastrike-test-bandit/engines/bandit"), cache_dir=Path("/tmp/sastrike-test-bandit-cache"),
        aset=aset, files=[entry], stacks=[], config={},
    )
    return await scanner.run(ctx)


def test_adapter_identity():
    scanner = BanditScanner()
    assert scanner.name == "bandit"
    assert scanner.role == "scanner"


async def test_bandit_finds_issues_in_tool_py(result):
    assert result.run.error is None
    assert len(result.findings) >= 2
    for f in result.findings:
        assert f.engine == "bandit"
        assert f.location.path == "scripts/tool.py"
        assert f.run_id == "test"
        assert f.rule_id.startswith("B")
        assert f.snippet  # a real physical line, not empty

    rule_ids = {f.rule_id for f in result.findings}
    # subprocess-with-shell-True (B404 import + B602/B603-family) should be present
    assert any(rid in rule_ids for rid in ("B602", "B603", "B604", "B605", "B607")) or "B404" in rule_ids


async def test_severity_and_confidence_mapped(result):
    from sastrike.contracts.finding import Confidence, Severity

    for f in result.findings:
        assert isinstance(f.severity, Severity)
        assert isinstance(f.confidence, Confidence)


async def test_category_and_cwe_populated(result):
    categorized = [f for f in result.findings if f.category != "other"]
    assert categorized, "expected at least one finding mapped to a non-'other' category"
    with_cwe = [f for f in result.findings if f.cwe]
    assert with_cwe, "expected at least one finding with a CWE id"
    for f in with_cwe:
        assert f.cwe.startswith("CWE-")


async def test_empty_file_set_is_a_noop():
    scanner = BanditScanner()
    aset = AnalysisSet(
        target_root=str(ROOT), stacks=[], entries=[], included_files=0, included_bytes=0, included_tokens=0,
        excluded_files=0, excluded_by_reason={}, rules_source="test",
    )
    ctx = EngineContext(
        run_id="test", target_root=ROOT, run_dir=Path("/tmp/sastrike-test-bandit-empty"),
        out_dir=Path("/tmp/sastrike-test-bandit-empty/engines/bandit"), cache_dir=Path("/tmp/sastrike-test-bandit-empty-cache"),
        aset=aset, files=[], stacks=[], config={},
    )
    result = await scanner.run(ctx)
    assert result.findings == []
    assert result.run.error is None
