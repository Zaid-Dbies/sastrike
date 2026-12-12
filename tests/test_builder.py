from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from sastrike.config import load_config
from sastrike.contracts.codeindex import EdgeKind, FlowEdge, Route
from sastrike.contracts.finding import Confidence
from sastrike.engine.treesitter.adapter import TreeSitterAdapter
from sastrike.index import flows as flows_mod
from sastrike.index import slices as slices_mod
from sastrike.index.builder import build_index
from sastrike.index.db import CodeIndexDB
from sastrike.index.ids import edge_id
from sastrike.orchestrator.bus import EventBus
from sastrike.target.analysis_set import build_analysis_set
from sastrike.target.loader import Target
from sastrike.target.stack_detect import detect_stacks

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "sample-polyglot"


class _FakeCfg:
    def __init__(self, runs_dir: Path) -> None:
        self._runs_dir = runs_dir

    def runs_path(self) -> Path:
        return self._runs_dir


class _FakeTarget:
    def __init__(self, root: Path, name: str) -> None:
        self.root = root
        self.name = name


class _NoopCheckpoint:
    def is_done(self, unit: str) -> bool:
        return False

    def mark_done(self, unit: str) -> None:
        pass


class _FakeRun:
    def __init__(self, run_id: str, run_dir: Path, target: _FakeTarget, cfg: _FakeCfg) -> None:
        self.run_id = run_id
        self.run_dir = run_dir
        self.target = target
        self.bus = EventBus(run_id, run_dir)
        self.checkpoint = _NoopCheckpoint()
        self.cfg = cfg


@pytest.fixture(scope="module")
def real_aset():
    cfg, _, _ = load_config()
    stacks = detect_stacks(FIXTURE_ROOT)
    target = Target(root=FIXTURE_ROOT, name="sample-polyglot")
    return build_analysis_set(target, cfg.analysis_set, stacks)


def _build(tmp_path: Path, aset) -> tuple[CodeIndexDB, dict]:
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    run = _FakeRun("test-run", run_dir, _FakeTarget(FIXTURE_ROOT, "sample-polyglot"), _FakeCfg(tmp_path / "runs"))
    engines_cfg = {"engines": {"treesitter": {"enabled": True}}, "slices": {"max_tokens": 60_000, "max_depth": 6}}
    summary = asyncio.run(build_index(run=run, aset=aset, adapters=[TreeSitterAdapter()], engines_cfg=engines_cfg))
    db = CodeIndexDB(run_dir / "index.sqlite")
    return db, {"summary": summary, "run_dir": run_dir}


def test_end_to_end_index_of_sample_polyglot(tmp_path: Path, real_aset) -> None:
    db, ctx = _build(tmp_path, real_aset)
    summary = ctx["summary"]

    assert summary.files_indexed > 0
    assert summary.symbols > 0
    assert (ctx["run_dir"] / "index.sqlite").exists()
    assert (ctx["run_dir"] / "index-summary.json").exists()
    assert (ctx["run_dir"] / "coverage.json").exists()

    # UserController class + method(s) exist
    controller = [s for s in db.symbols(kind="class") if s.name == "UserController"]
    assert controller
    methods = [s for s in db.symbols(kind="method") if s.parent_id == controller[0].id]
    assert any(m.name == "show" for m in methods)
    show_symbol = next(m for m in methods if m.name == "show")

    # DB::select sink and $request->... source in the same method
    sinks = db.taint_nodes(role="sink", sub_kind="sql", symbol_id=show_symbol.id)
    sources = db.taint_nodes(role="source", sub_kind="request_input", symbol_id=show_symbol.id)
    assert sinks and sources

    # a heuristic flow joins them
    flows = db.flows(source_id=sources[0].id, sink_id=sinks[0].id)
    assert flows and flows[0].complete is False
    assert flows[0].engine == "index-heuristic"

    # App.jsx dangerouslySetInnerHTML raw_html sink
    raw_html = db.taint_nodes(role="sink", sub_kind="raw_html")
    assert any("App.jsx" in t.location.path for t in raw_html)

    # scripts/tool.py subprocess shell sink
    shell = db.taint_nodes(role="sink", sub_kind="shell")
    assert any("tool.py" in t.location.path for t in shell)

    # coverage statuses computed
    statuses = {c.status.value for c in db.coverage()}
    assert statuses  # non-empty
    assert "skipped" in statuses  # vendor/, node_modules/, .env, etc. are excluded

    engine_runs = db.engine_runs()
    assert any(r.engine == "treesitter" and r.error is None for r in engine_runs)

    db.close()


def test_slices_after_hand_inserted_route(tmp_path: Path, real_aset) -> None:
    db, _ctx = _build(tmp_path, real_aset)

    controller = next(s for s in db.symbols(kind="class") if s.name == "UserController")
    show = next(s for s in db.symbols(kind="method") if s.parent_id == controller.id and s.name == "show")

    route = Route(
        id="rt-hand-1", stack=controller.stack, methods=["GET"], path="/user/{id}",
        handler_raw="UserController@show", handler_symbol_id=show.id,
        location=show.location.model_copy(update={"path": "routes/web.php", "start_line": 6}),
    )
    db.upsert_routes([route])

    flows_mod.build_structural_edges(db)
    flows_mod.join_intraprocedural(db)
    slices = slices_mod.build_slices(db, max_tokens=60_000, max_depth=6)

    assert slices
    matching = [s for s in slices if "rt-hand-1" in s.root_ids]
    assert matching
    assert show.id in matching[0].symbol_ids

    db.close()


def test_reaches_over_hand_built_graph(tmp_path: Path, real_aset) -> None:
    db, _ = _build(tmp_path, real_aset)
    edges = [
        FlowEdge(id=edge_id(EdgeKind.CALL, "X", "Y", None, None), kind=EdgeKind.CALL, from_id="X", to_id="Y",
                 engine="test", confidence=Confidence.HIGH),
        FlowEdge(id=edge_id(EdgeKind.CALL, "Y", "Z", None, None), kind=EdgeKind.CALL, from_id="Y", to_id="Z",
                 engine="test", confidence=Confidence.HIGH),
    ]
    db.upsert_edges(edges)
    paths = db.reaches("X", "Z")
    assert len(paths) == 1
    assert [e.id for e in paths[0]] == [edges[0].id, edges[1].id]
    db.close()
