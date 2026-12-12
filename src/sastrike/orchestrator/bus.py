"""EventBus — the ONE state feed. Every emit() is persisted to run_dir/events.jsonl and fanned out to
live subscribers (the dashboard's websocket, the governor's own listeners, etc).

Threading/asyncio note: `emit()` is a plain synchronous method (no `await`, no lock). It is only ever
called from the single asyncio event loop that runs a given Run, so there is no concurrent-mutation
hazard on `_seq`/`_history`/`_subscribers` to guard against; if that assumption changes (e.g. emitting
from a worker thread) this needs a real lock.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from sastrike.contracts import EventKind, StateEvent
from sastrike.logging import get_logger

logger = get_logger(__name__)


def _seed_seq(events_path: Path) -> int:
    """The next `seq` a resumed run should emit: the last line of `events_path` that parses as a
    StateEvent, +1. Missing/empty file -> 0. A corrupt or partial trailing line (the process can be
    killed mid-`write()`, since `emit()` appends without a preceding fsync-and-check) is skipped, not
    treated as an error -- seed from the last line that DOES parse, same as `EventBus.replay()`
    tolerating nothing but this one extra case."""
    if not events_path.exists():
        return 0
    last_seq: int | None = None
    with events_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                event = StateEvent.model_validate_json(line)
            except ValueError:
                continue  # corrupt/partial trailing line after a crash -- skip it, don't raise
            last_seq = event.seq
    return 0 if last_seq is None else last_seq + 1


class EventBus:
    def __init__(self, run_id: str, run_dir: Path, *, seq: int = 0) -> None:
        self.run_id = run_id
        self._run_dir = Path(run_dir)
        self._run_dir.mkdir(parents=True, exist_ok=True)
        self._events_path = self._run_dir / "events.jsonl"
        self._seq = seq
        self._history: list[StateEvent] = []
        self._subscribers: list[asyncio.Queue[StateEvent]] = []

    @classmethod
    def from_run_dir(cls, run_id: str, run_dir: Path) -> EventBus:
        """For `Run.load()`: seeds `_seq` from the last valid line of `run_dir/events.jsonl` + 1, so
        a resumed run's events keep incrementing instead of restarting at 0 -- which would break
        replay ordering and any `since=N` filter (dashboard, `/api/runs/{id}/events`) for the rest of
        the run. See `_seed_seq` for how a corrupt trailing line is handled."""
        run_dir = Path(run_dir)
        return cls(run_id, run_dir, seq=_seed_seq(run_dir / "events.jsonl"))

    @property
    def next_seq(self) -> int:
        """The seq the next emit() will use -- for logging/diagnostics only."""
        return self._seq

    def emit(self, kind: EventKind, *, agent: str | None = None, **payload: Any) -> StateEvent:
        event = StateEvent(seq=self._seq, run_id=self.run_id, kind=kind, agent=agent, payload=payload)
        self._seq += 1
        self._history.append(event)

        with self._events_path.open("a", encoding="utf-8") as fh:
            fh.write(event.model_dump_json() + "\n")
            fh.flush()

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass  # no running loop: persisted above, nothing to fan out to right now
        else:
            for q in list(self._subscribers):
                try:
                    q.put_nowait(event)
                except asyncio.QueueFull:
                    logger.warning("bus.subscriber_queue_full", run_id=self.run_id, seq=event.seq)

        return event

    def subscribe(self) -> asyncio.Queue[StateEvent]:
        q: asyncio.Queue[StateEvent] = asyncio.Queue()
        self._subscribers.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[StateEvent]) -> None:
        try:
            self._subscribers.remove(q)
        except ValueError:
            pass

    def history(self) -> list[StateEvent]:
        return list(self._history)

    @staticmethod
    def replay(run_dir: Path) -> list[StateEvent]:
        path = Path(run_dir) / "events.jsonl"
        if not path.exists():
            return []
        events: list[StateEvent] = []
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                events.append(StateEvent.model_validate_json(line))
        return events
