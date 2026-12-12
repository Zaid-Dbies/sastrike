"""Shared helpers for tests/test_php_*.py. Not itself a test module (no test_ prefix — pytest will
not collect it); factored out because several php test files need the same fake AnalysisSet /
EngineContext scaffolding to exercise adapters without going through the full pipeline."""

from __future__ import annotations

from pathlib import Path

from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, Stack, StackDetection
from sastrike.engine.base import EngineContext

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "php"
LARAVEL_SAMPLE_ROOT = FIXTURES_DIR / "laravel-sample"
SAMPLE_POLYGLOT_ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"


def php_entries(root: Path, *, stack: Stack = Stack.PHP_LARAVEL) -> list[AnalysisSetEntry]:
    """Build AnalysisSetEntry objects for every .php/.blade.php file under root, mirroring what
    target/analysis_set.py would produce (language_for: '.blade.php' before '.php')."""
    entries = []
    for path in sorted(root.rglob("*.php")):
        rel = path.relative_to(root).as_posix()
        language = Language.BLADE if rel.endswith(".blade.php") else Language.PHP
        entries.append(
            AnalysisSetEntry(
                path=rel,
                size_bytes=path.stat().st_size,
                language=language,
                stack=stack,
                included=True,
                reason=None,
                est_tokens=max(1, path.stat().st_size // 4),
                digest="0" * 64,
                changed=True,
            )
        )
    return entries


def build_ctx(
    *,
    run_dir: Path,
    engine_name: str,
    target_root: Path = LARAVEL_SAMPLE_ROOT,
    stack: Stack = Stack.PHP_LARAVEL,
    config: dict | None = None,
    docker_cfg: dict | None = None,
) -> EngineContext:
    files = php_entries(target_root, stack=stack)
    aset = AnalysisSet(
        target_root=str(target_root),
        stacks=[StackDetection(stack=stack, root=".", evidence=["test fixture"])],
        entries=files,
        included_files=len(files),
        included_bytes=sum(f.size_bytes for f in files),
        included_tokens=sum(f.est_tokens for f in files),
        excluded_files=0,
        excluded_by_reason={},
        rules_source="test",
    )
    out_dir = run_dir / "engines" / engine_name
    cache_dir = run_dir / "cache"
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    return EngineContext(
        run_id="test-run",
        target_root=target_root,
        run_dir=run_dir,
        out_dir=out_dir,
        cache_dir=cache_dir,
        aset=aset,
        files=files,
        stacks=aset.stacks,
        config=config or {},
        docker=docker_cfg or {},
    )
