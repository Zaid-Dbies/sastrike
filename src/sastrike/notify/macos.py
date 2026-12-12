"""macOS notifications via `osascript`. No-op (with a log line) off-darwin or when disabled; errors
are swallowed (also logged) since a failed notification must never break a run."""

from __future__ import annotations

import subprocess
import sys
from typing import Any

from sastrike.contracts.events import EventKind
from sastrike.logging import get_logger

log = get_logger(__name__)


def _escape(text: str) -> str:
    """Escape for embedding inside a double-quoted AppleScript string literal."""
    return text.replace("\\", "\\\\").replace('"', '\\"')


def notify(
    title: str,
    message: str,
    *,
    subtitle: str | None = None,
    sound: bool = False,
    enabled: bool = True,
    bus: Any = None,
) -> None:
    """Display a macOS notification. `bus`, if given, also gets a mirrored `notification` event
    (independent of whether the OS-level notification actually fired)."""
    if bus is not None:
        bus.emit(EventKind.NOTIFICATION, title=title, message=message, subtitle=subtitle, sound=sound)

    if not enabled:
        log.info("notify.disabled", title=title)
        return

    if sys.platform != "darwin":
        log.info("notify.skipped_non_darwin", title=title, message=message)
        return

    script = f'display notification "{_escape(message)}" with title "{_escape(title)}"'
    if subtitle:
        script += f' subtitle "{_escape(subtitle)}"'
    if sound:
        script += ' sound name "default"'

    try:
        subprocess.run(["osascript", "-e", script], timeout=5, check=False, capture_output=True)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("notify.failed", error=str(exc), title=title)
