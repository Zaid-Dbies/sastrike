"""End-to-end adapter tests that actually invoke Docker (sastrike/php-tools:8.3 must be built —
`docker build -t sastrike/php-tools:8.3 -f docker/php-tools/Dockerfile .` from the repo root).
Auto-skipped when no Docker daemon is reachable (see tests/conftest.py)."""

from __future__ import annotations

import pytest
from php_test_helpers import build_ctx

from sastrike.engine.php.blade import BladeAdapter
from sastrike.engine.php.laravel import LaravelAdapter
from sastrike.engine.php.php_parser import PhpParserAdapter
from sastrike.engine.php.phpstan import PhpstanAdapter
from sastrike.engine.php.progpilot import ProgpilotAdapter
from sastrike.engine.php.psalm import PsalmAdapter

pytestmark = pytest.mark.docker


async def test_php_parser_adapter_live(tmp_path):
    ctx = build_ctx(run_dir=tmp_path / "run", engine_name="php-parser")
    result = await PhpParserAdapter().run(ctx)
    assert result.run.error is None
    assert result.run.exit_code == 0
    assert len(result.symbols) > 10
    assert len(result.routes) == 9
    assert len(result.middleware) == 12
    assert any(t.role == "sink" and t.sub_kind == "sql" for t in result.taint_nodes)
    assert result.run.sandbox.startswith("docker:")


async def test_blade_adapter_live(tmp_path):
    ctx = build_ctx(run_dir=tmp_path / "run", engine_name="blade")
    result = await BladeAdapter().run(ctx)
    assert result.run.error is None
    assert len(result.symbols) == 1
    assert result.symbols[0].name == "posts.show"
    assert any(t.pattern_id == "blade.raw_echo" for t in result.taint_nodes)


async def test_php_parser_then_laravel_pipeline_live(tmp_path):
    """Also a regression test for the ordering + name-mismatch bugs found running `sastrike index`
    on a real Laravel app: PhpParserAdapter.name is "php-parser" (hyphen); laravel.py reads that
    EXACT sibling out_dir name off disk, so this must match or laravel silently no-ops."""
    run_dir = tmp_path / "run"
    php_ctx = build_ctx(run_dir=run_dir, engine_name="php-parser")
    php_result = await PhpParserAdapter().run(php_ctx)
    assert php_result.run.error is None

    laravel_ctx = build_ctx(run_dir=run_dir, engine_name="laravel")
    laravel_result = await LaravelAdapter().run(laravel_ctx)
    assert laravel_result.run.error is None
    assert any(f.category == "mass-assignment" for f in laravel_result.findings)
    assert any(f.category == "unauthenticated-mutating-route" for f in laravel_result.findings)
    preview = next(r for r in laravel_result.routes if r.path == "/posts/{post}/preview")
    assert preview.handler_symbol_id is not None


async def test_psalm_adapter_live(tmp_path):
    ctx = build_ctx(run_dir=tmp_path / "run", engine_name="psalm", config={"level": 4, "timeout_s": 300})
    result = await PsalmAdapter().run(ctx)
    assert result.run.error is None
    assert result.run.version is not None


async def test_phpstan_adapter_live_default_suppresses_findings(tmp_path):
    # emit_findings defaults to False (config/engines.yaml) — 586 keyword-matched "security
    # relevant" findings on a 51-file real app is unusable noise for the Auditor. Default run
    # must emit zero Finding objects, but still write the raw JSON and report counts via
    # run.error (the only free-text field on the frozen EngineRun contract).
    ctx = build_ctx(run_dir=tmp_path / "run", engine_name="phpstan", config={"level": 5, "timeout_s": 300})
    result = await PhpstanAdapter().run(ctx)
    assert result.run.version is not None
    assert result.findings == []
    assert result.run.error is not None and "emit_findings=false" in result.run.error
    assert (ctx.out_dir / "phpstan.json").is_file()


async def test_phpstan_adapter_live_emit_findings_opt_in(tmp_path):
    ctx = build_ctx(
        run_dir=tmp_path / "run", engine_name="phpstan",
        config={"level": 5, "timeout_s": 300, "emit_findings": True},
    )
    result = await PhpstanAdapter().run(ctx)
    assert result.run.version is not None
    assert result.run.error is None
    assert result.run.findings == len(result.findings)


async def test_progpilot_adapter_live(tmp_path):
    ctx = build_ctx(run_dir=tmp_path / "run", engine_name="progpilot", config={"timeout_s": 120})
    result = await ProgpilotAdapter().run(ctx)
    assert result.run.error is None
    assert result.run.version is not None
