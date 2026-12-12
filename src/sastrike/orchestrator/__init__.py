"""Run lifecycle, checkpointing, the scan pipeline and finding-status transitions.

`bus.py` holds the EventBus; everything here imports it and the shared `contracts` types, never
re-defines them.
"""

from __future__ import annotations
