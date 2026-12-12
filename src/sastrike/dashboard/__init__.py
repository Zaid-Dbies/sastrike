"""Plain live dashboard: FastAPI + a vanilla-JS page driven entirely by the StateEvent stream — the
one state feed any other front end would consume."""

from __future__ import annotations

from sastrike.dashboard.server import DashboardServer, RunRegistry, create_app

__all__ = ["DashboardServer", "RunRegistry", "create_app"]
