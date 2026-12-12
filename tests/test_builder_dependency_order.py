"""Regression test for the ordering bug found running `sastrike index` on a real Laravel app:
`laravel` failed with "dump.jsonl not found — run php_parser before laravel" because
build_index() ran all indexers concurrently via a single asyncio.gather(). build_index() now
schedules indexers (and scanners) in topological waves keyed off an optional duck-typed
`depends_on: set[str]` adapter attribute — see index/builder.py `_topo_waves`.

Uses minimal fake adapters (no Docker, no real PHP) so this is a fast, deterministic unit test of
the scheduling behavior itself, independent of any specific engine.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from sastrike.contracts.index import AnalysisSet, Language
from sastrike.engine.base import EngineResult, finish_run, started_run
from sastrike.index.builder import _topo_waves, build_index
from sastrike.orchestrator.bus import EventBus


class _FakeCfg:
    def __init__(self, runs_dir: Path) -> None:
        self._runs_dir = runs_dir

    def runs_path(self) -> Path:
        return self._runs_dir


class _FakeTarget:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.name = "fake"


class _FakeRun:
    def __init__(self, run_dir: Path, cfg: _FakeCfg, target: _FakeTarget) -> None:
        self.run_id = "test-run"
        self.run_dir = run_dir
        self.target = target
        self.bus = EventBus(self.run_id, run_dir)
        self.cfg = cfg
        # no .checkpoint attribute at all — build_index must treat that as "nothing done yet"


def _empty_aset(root: Path) -> AnalysisSet:
    return AnalysisSet(
        target_root=str(root), stacks=[], entries=[], included_files=0, included_bytes=0,
        included_tokens=0, excluded_files=0, excluded_by_reason={}, rules_source="test",
    )


def _make_adapter(name: str, role: str, *, depends_on: set[str] | None, events: list[str], delay: float = 0.0):
    class _Adapter:
        pass

    a = _Adapter()
    a.name = name
    a.role = role
    a.languages = {Language.PHP}
    a.stacks = None
    if depends_on is not None:
        a.depends_on = depends_on

    def available() -> tuple[bool, str]:
        return True, "fake"

    async def run(ctx) -> EngineResult:
        events.append(f"{name}:start")
        if delay:
            await asyncio.sleep(delay)
        events.append(f"{name}:end")
        started = started_run(name, None, 0)
        return EngineResult(run=finish_run(started, exit_code=0, findings=0))

    a.available = available
    a.run = run
    return a


def test_topo_waves_groups_by_dependency():
    events: list[str] = []
    a = _make_adapter("php_parser", "indexer", depends_on=None, events=events)
    b = _make_adapter("laravel", "indexer", depends_on={"php_parser"}, events=events)
    c = _make_adapter("blade", "indexer", depends_on=None, events=events)

    waves = _topo_waves([a, b, c])
    assert [sorted(w.name for w in wave) for wave in waves] == [["blade", "php_parser"], ["laravel"]]


def test_topo_waves_ignores_dependency_on_absent_adapter():
    events: list[str] = []
    b = _make_adapter("laravel", "indexer", depends_on={"php_parser"}, events=events)
    waves = _topo_waves([b])
    # php_parser isn't in the adapter list at all (e.g. disabled) — must not deadlock.
    assert [w.name for wave in waves for w in wave] == ["laravel"]


def test_topo_waves_breaks_cycles_instead_of_hanging():
    events: list[str] = []
    a = _make_adapter("a", "indexer", depends_on={"b"}, events=events)
    b = _make_adapter("b", "indexer", depends_on={"a"}, events=events)
    waves = _topo_waves([a, b])
    assert len(waves) == 1
    assert {w.name for w in waves[0]} == {"a", "b"}


async def test_build_index_runs_dependent_adapter_after_its_dependency(tmp_path: Path):
    """End-to-end through build_index(): `laravel` (depends_on={"php_parser"}) must not observe
    php_parser as unfinished. php_parser is given an artificial delay so a naive
    asyncio.gather(*everything) would start `laravel` first/concurrently and fail this."""
    events: list[str] = []
    php_parser = _make_adapter("php_parser", "indexer", depends_on=None, events=events, delay=0.15)
    laravel = _make_adapter("laravel", "indexer", depends_on={"php_parser"}, events=events)
    blade = _make_adapter("blade", "indexer", depends_on=None, events=events)

    root = tmp_path / "target"
    root.mkdir()
    run_dir = tmp_path / "run"
    run = _FakeRun(run_dir, _FakeCfg(tmp_path / "runs"), _FakeTarget(root))
    aset = _empty_aset(root)

    summary = await build_index(
        run=run, aset=aset, adapters=[php_parser, laravel, blade],
        engines_cfg={"engines": {}, "slices": {}},
    )
    assert summary is not None

    assert events.index("php_parser:end") < events.index("laravel:start"), (
        f"laravel must not start before php_parser finishes: {events}"
    )
    # blade has no dependency, so it may run concurrently with php_parser (not asserted either way).
    assert "blade:start" in events and "blade:end" in events


@pytest.mark.parametrize("role", ["indexer", "scanner"])
async def test_build_index_applies_wave_scheduling_to_both_roles(tmp_path: Path, role: str):
    events: list[str] = []
    first = _make_adapter("first", role, depends_on=None, events=events, delay=0.1)
    second = _make_adapter("second", role, depends_on={"first"}, events=events)

    root = tmp_path / "target"
    root.mkdir()
    run_dir = tmp_path / "run"
    run = _FakeRun(run_dir, _FakeCfg(tmp_path / "runs"), _FakeTarget(root))
    aset = _empty_aset(root)

    await build_index(run=run, aset=aset, adapters=[first, second], engines_cfg={"engines": {}, "slices": {}})
    assert events.index("first:end") < events.index("second:start")
