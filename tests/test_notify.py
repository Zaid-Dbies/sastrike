"""notify(): escaping, enabled/disabled, platform gating, bus mirroring, error swallowing."""

from __future__ import annotations

import subprocess

from sastrike.contracts.events import EventKind
from sastrike.notify.macos import _escape, notify


class _FakeBus:
    def __init__(self) -> None:
        self.events: list[tuple[EventKind, dict]] = []

    def emit(self, kind: EventKind, *, agent=None, **payload):
        self.events.append((kind, payload))


def test_escape_quotes_and_backslashes() -> None:
    assert _escape('He said "hi"') == 'He said \\"hi\\"'
    assert _escape("a\\b") == "a\\\\b"
    assert _escape('back\\slash and "quote"') == 'back\\\\slash and \\"quote\\"'


def test_notify_disabled_never_calls_subprocess(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append((a, k)))
    monkeypatch.setattr("sastrike.notify.macos.sys.platform", "darwin")
    notify("t", "m", enabled=False)
    assert calls == []


def test_notify_skipped_on_non_darwin(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append((a, k)))
    monkeypatch.setattr("sastrike.notify.macos.sys.platform", "linux")
    notify("t", "m")
    assert calls == []


def test_notify_invokes_osascript_with_escaped_script(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append((a, k)))
    monkeypatch.setattr("sastrike.notify.macos.sys.platform", "darwin")

    title = 'Sastrike: run paused — budget'
    message = 'path\\to\\file "quoted"'
    notify(title, message, subtitle="sub", sound=True)

    assert len(calls) == 1
    args, kwargs = calls[0]
    cmd = args[0]
    assert cmd[0] == "osascript"
    assert cmd[1] == "-e"
    script = cmd[2]
    assert _escape(title) in script
    assert _escape(message) in script
    assert "subtitle" in script
    assert "sound name" in script
    assert kwargs.get("timeout") == 5


def test_notify_swallows_subprocess_errors(monkeypatch) -> None:
    monkeypatch.setattr("sastrike.notify.macos.sys.platform", "darwin")

    def _raise(*a, **k):
        raise OSError("boom")

    monkeypatch.setattr(subprocess, "run", _raise)
    notify("t", "m")  # must not raise


def test_notify_mirrors_notification_event_on_bus_regardless_of_platform(monkeypatch) -> None:
    monkeypatch.setattr("sastrike.notify.macos.sys.platform", "linux")
    bus = _FakeBus()
    notify("t", "m", bus=bus)
    assert len(bus.events) == 1
    kind, payload = bus.events[0]
    assert kind == EventKind.NOTIFICATION
    assert payload["title"] == "t"
    assert payload["message"] == "m"


def test_notify_mirrors_event_even_when_disabled(monkeypatch) -> None:
    bus = _FakeBus()
    notify("t", "m", enabled=False, bus=bus)
    assert len(bus.events) == 1
