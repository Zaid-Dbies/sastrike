from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from sastrike.contracts import EventKind
from sastrike.orchestrator.bus import EventBus


def test_emit_assigns_monotonic_seq(tmp_path: Path):
    bus = EventBus(run_id="run-1", run_dir=tmp_path / "run")
    e0 = bus.emit(EventKind.RUN_CREATED)
    e1 = bus.emit(EventKind.PHASE_STARTED, phase="analysis-set")
    e2 = bus.emit(EventKind.PHASE_COMPLETED, phase="analysis-set")
    assert [e0.seq, e1.seq, e2.seq] == [0, 1, 2]
    assert e0.run_id == "run-1"


def test_emit_persists_and_replay_round_trips(tmp_path: Path):
    run_dir = tmp_path / "run"
    bus = EventBus(run_id="run-1", run_dir=run_dir)
    bus.emit(EventKind.RUN_CREATED)
    bus.emit(EventKind.AGENT_SPAWNED, agent="sast", role="sast", model="gpt-5")
    bus.emit(EventKind.RUN_COMPLETED)

    events_path = run_dir / "events.jsonl"
    assert events_path.exists()
    assert len(events_path.read_text(encoding="utf-8").strip().splitlines()) == 3

    replayed = EventBus.replay(run_dir)
    assert len(replayed) == 3
    assert [e.seq for e in replayed] == [0, 1, 2]
    assert [e.kind for e in replayed] == [EventKind.RUN_CREATED, EventKind.AGENT_SPAWNED, EventKind.RUN_COMPLETED]
    assert replayed[1].agent == "sast"
    assert replayed[1].payload["role"] == "sast"


def test_replay_on_missing_file_returns_empty(tmp_path: Path):
    assert EventBus.replay(tmp_path / "does-not-exist") == []


def test_history_returns_all_events_in_order(tmp_path: Path):
    bus = EventBus(run_id="run-1", run_dir=tmp_path / "run")
    bus.emit(EventKind.RUN_CREATED)
    bus.emit(EventKind.RUN_STARTED)
    history = bus.history()
    assert [e.kind for e in history] == [EventKind.RUN_CREATED, EventKind.RUN_STARTED]


@pytest.mark.asyncio
async def test_subscriber_receives_events_emitted_from_the_loop(tmp_path: Path):
    bus = EventBus(run_id="run-1", run_dir=tmp_path / "run")
    q = bus.subscribe()

    event = bus.emit(EventKind.RUN_STARTED)

    received = await asyncio.wait_for(q.get(), timeout=1.0)
    assert received.seq == event.seq
    assert received.kind == EventKind.RUN_STARTED


@pytest.mark.asyncio
async def test_unsubscribe_stops_delivery(tmp_path: Path):
    bus = EventBus(run_id="run-1", run_dir=tmp_path / "run")
    q = bus.subscribe()

    bus.emit(EventKind.RUN_STARTED)
    await asyncio.wait_for(q.get(), timeout=1.0)

    bus.unsubscribe(q)
    bus.emit(EventKind.RUN_COMPLETED)

    assert q.empty()
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(q.get(), timeout=0.1)


def test_emit_without_running_loop_only_persists(tmp_path: Path):
    # Called synchronously, no asyncio loop running: must not raise, and must still persist + subscribe
    # correctly for a later `history()`/`replay()` read.
    bus = EventBus(run_id="run-1", run_dir=tmp_path / "run")
    q = bus.subscribe()
    event = bus.emit(EventKind.RUN_CREATED)
    assert q.empty()  # no loop running -> not fanned out
    assert bus.history() == [event]
