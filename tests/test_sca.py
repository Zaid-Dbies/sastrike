from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from sastrike.config import load_config
from sastrike.contracts.finding import Engine, Severity
from sastrike.engine.base import EngineContext
from sastrike.engine.sca.osv import OsvAdapter, _find_manifest_files
from sastrike.target.analysis_set import build_analysis_set
from sastrike.target.loader import load_target
from sastrike.target.stack_detect import detect_stacks

FIXTURE = Path(__file__).parent / "fixtures" / "sample-polyglot"


@pytest.fixture(scope="module")
def osv_available():
    if not shutil.which("osv-scanner"):
        pytest.skip("osv-scanner not found on PATH (brew install osv-scanner)")


def _ctx(tmp_path, target_root: Path, config: dict | None = None) -> EngineContext:
    sastrike_cfg, _, _ = load_config()
    stacks = detect_stacks(target_root) if target_root == FIXTURE else []
    aset = build_analysis_set(load_target(target_root), sastrike_cfg.analysis_set, stacks) if target_root == FIXTURE else None
    if aset is None:
        # a bare tmp target: build a minimal analysis set manually isn't needed — osv doesn't use aset
        from sastrike.contracts.index import AnalysisSet

        aset = AnalysisSet(
            target_root=str(target_root),
            stacks=[],
            entries=[],
            included_files=0,
            included_bytes=0,
            included_tokens=0,
            excluded_files=0,
            excluded_by_reason={},
            rules_source="test",
        )
    return EngineContext(
        run_id="test-run",
        target_root=target_root,
        run_dir=tmp_path / "run",
        out_dir=tmp_path / "run" / "engines" / "sca",
        cache_dir=tmp_path / "cache",
        aset=aset,
        files=aset.entries,
        stacks=stacks,
        config=config or {"timeout_s": 120, "osv": {"enabled": True, "offline": False}},
        docker={},
    )


def test_adapter_metadata():
    adapter = OsvAdapter()
    assert adapter.name == "sca"
    assert adapter.role == "sca"
    assert adapter.stacks is None


def test_find_manifest_files_excludes_vendor_and_node_modules(tmp_path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "composer.lock").write_text("{}", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "package-lock.json").write_text("{}", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    (tmp_path / "requirements-dev.txt").write_text("pytest==8.0.0\n", encoding="utf-8")

    found = {p.name for p in _find_manifest_files(tmp_path)}
    assert found == {"requirements.txt", "requirements-dev.txt"}


def test_available_reports_version_or_reason():
    adapter = OsvAdapter()
    ok, info = adapter.available()
    assert isinstance(ok, bool)
    assert isinstance(info, str) and info


@pytest.mark.asyncio
async def test_run_with_no_manifests_short_circuits(tmp_path):
    empty_dir = tmp_path / "empty-target"
    empty_dir.mkdir()
    ctx = _ctx(tmp_path, empty_dir)
    adapter = OsvAdapter()
    result = await adapter.run(ctx)
    assert result.findings == []
    assert result.run.error is not None and "no dependency manifests" in result.run.error
    assert result.run.files_in_scope == 0


@pytest.mark.asyncio
async def test_run_disabled_by_config_short_circuits(tmp_path):
    ctx = _ctx(tmp_path, FIXTURE, config={"osv": {"enabled": False}})
    adapter = OsvAdapter()
    result = await adapter.run(ctx)
    assert result.findings == []
    assert result.run.error == "disabled by config"


@pytest.mark.asyncio
async def test_run_against_vulnerable_requirements_txt(osv_available, tmp_path):
    target = tmp_path / "vuln-target"
    target.mkdir()
    (target / "requirements.txt").write_text("django==2.0.0\n", encoding="utf-8")

    ctx = _ctx(tmp_path, target, config={"timeout_s": 120, "osv": {"enabled": True, "offline": False}})
    adapter = OsvAdapter()
    result = await adapter.run(ctx)

    assert result.run.error is None, result.run.error
    assert result.run.exit_code in (0, 1)
    assert len(result.findings) > 0

    f = result.findings[0]
    assert f.engine == Engine.SCA
    assert f.category == "dependency"
    assert f.cwe is None
    assert f.location.path == "requirements.txt"
    assert f.location.start_line == 1  # no per-package line info from osv-scanner -> line 1
    assert f.extra["package"] == "django"
    assert f.extra["version"] == "2.0.0"
    assert len(f.extra["advisory_ids"]) >= 1
    assert "network_note" in f.extra
    assert f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    assert "django@2.0.0" in f.title


@pytest.mark.asyncio
async def test_run_against_sample_polyglot_requirements(osv_available, tmp_path):
    ctx = _ctx(tmp_path, FIXTURE)
    adapter = OsvAdapter()
    result = await adapter.run(ctx)
    assert result.run.error is None, result.run.error
    assert result.run.exit_code in (0, 1)
    # not asserting on finding count (flask/requests pins may or may not be vulnerable at test time) —
    # just that the run completed cleanly and produced a valid SARIF file.
    assert (ctx.out_dir / "osv.sarif").exists()


def test_dependency_scan_does_not_obey_a_gitignore_above_the_target(tmp_path) -> None:
    """Uploaded projects live in `targets/`, which Sastrike's own .gitignore ignores. osv-scanner obeys
    .gitignore by default, so without this flag it skipped the whole project and reported nothing."""
    from sastrike.engine.sca.osv import build_command

    cmd = build_command("/usr/bin/osv-scanner", tmp_path / "osv.sarif", tmp_path / "target", secret_files=[".env"], offline=False)
    assert "--no-ignore" in cmd
    assert cmd[:4] == ["/usr/bin/osv-scanner", "scan", "source", "-r"]
    assert cmd[-1] == str(tmp_path / "target")
    assert "g:.env" in cmd and "--offline" not in cmd
    assert "--offline" in build_command("x", tmp_path / "o", tmp_path, secret_files=[], offline=True)
