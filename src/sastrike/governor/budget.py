"""BudgetGovernor: reserve-before-spend enforcement so a call never gets charged if it can't be paid
for. Not thread-safe by design — see the note on EventBus; it assumes a single asyncio event loop."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sastrike.contracts import EventKind
from sastrike.logging import get_logger
from sastrike.orchestrator.bus import EventBus
from sastrike.router.base import Usage

logger = get_logger(__name__)


class BudgetPaused(Exception):
    """Raised by `reserve()` when spent + reserved + the new request would exceed the budget."""

    def __init__(
        self,
        *,
        spent_usd: float,
        reserved_usd: float,
        budget_usd: float,
        requested_usd: float,
        agent: str,
        phase: str,
    ) -> None:
        self.spent_usd = spent_usd
        self.reserved_usd = reserved_usd
        self.budget_usd = budget_usd
        self.requested_usd = requested_usd
        self.agent = agent
        self.phase = phase
        super().__init__(
            f"budget paused: spent=${spent_usd:.4f} + reserved=${reserved_usd:.4f} + "
            f"requested=${requested_usd:.4f} would exceed budget=${budget_usd:.4f} "
            f"(agent={agent!r}, phase={phase!r})"
        )


@dataclass
class _Reservation:
    id: str
    agent: str
    phase: str
    est_usd: float


class BudgetGovernor:
    def __init__(
        self,
        budget_usd: float,
        warn_at: float,
        bus: EventBus,
        run_id: str,
        *,
        spent_usd: float = 0.0,
    ) -> None:
        self.budget_usd = budget_usd
        self.warn_at = warn_at
        self.run_id = run_id
        self.spent_usd = spent_usd
        self.reserved_usd = 0.0
        self._bus = bus
        self._reservations: dict[str, _Reservation] = {}
        self._warned = False

    def reserve(self, *, agent: str, phase: str, est_usd: float) -> str:
        """Raises BudgetPaused if spent + reserved + est_usd would exceed the budget. Emits
        `budget.warning` once (not on every call) the first time a reservation crosses warn_at."""
        projected = self.spent_usd + self.reserved_usd + est_usd
        if projected > self.budget_usd:
            raise BudgetPaused(
                spent_usd=self.spent_usd,
                reserved_usd=self.reserved_usd,
                budget_usd=self.budget_usd,
                requested_usd=est_usd,
                agent=agent,
                phase=phase,
            )

        reservation_id = uuid.uuid4().hex
        self._reservations[reservation_id] = _Reservation(id=reservation_id, agent=agent, phase=phase, est_usd=est_usd)
        self.reserved_usd += est_usd

        if not self._warned and self.budget_usd > 0 and projected >= self.budget_usd * self.warn_at:
            self._warned = True
            self._bus.emit(
                EventKind.BUDGET_WARNING,
                agent=agent,
                phase=phase,
                spent_usd=self.spent_usd,
                reserved_usd=self.reserved_usd,
                budget_usd=self.budget_usd,
                fraction=projected / self.budget_usd,
            )
            logger.warning("budget.warning", run_id=self.run_id, fraction=projected / self.budget_usd)

        return reservation_id

    def charge(self, reservation_id: str, *, actual_usd: float, usage: Usage, model: str) -> None:
        """Releases the reservation, adds the actual spend, and emits `cost.charged`."""
        reservation = self._reservations.pop(reservation_id, None)
        if reservation is None:
            raise KeyError(f"unknown or already-resolved reservation {reservation_id!r}")
        self.reserved_usd -= reservation.est_usd
        self.spent_usd += actual_usd
        self._bus.emit(
            EventKind.COST_CHARGED,
            agent=reservation.agent,
            phase=reservation.phase,
            model=model,
            input_tokens=usage.input_tokens,
            output_tokens=usage.output_tokens,
            cached_input_tokens=usage.cached_input_tokens,
            reasoning_tokens=usage.reasoning_tokens,
            usd=actual_usd,
        )

    def release(self, reservation_id: str) -> None:
        """Cancels a reservation without charging (e.g. the backend call raised)."""
        reservation = self._reservations.pop(reservation_id, None)
        if reservation is None:
            return
        self.reserved_usd -= reservation.est_usd

    def raise_budget(self, new_budget_usd: float) -> None:
        """For resume-after-pause: raise the budget ceiling and allow warn_at to fire again."""
        self.budget_usd = new_budget_usd
        self._warned = False
