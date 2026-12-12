"""structlog setup: console for humans, JSONL per run for machines/replay."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import structlog

_configured = False


def configure_logging(run_dir: Path | None = None, level: str = "INFO") -> None:
    global _configured
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if run_dir is not None:
        run_dir.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(run_dir / "log.jsonl", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(message)s"))
        fh.addFilter(lambda r: setattr(r, "_json", True) or True)
        handlers.append(fh)
    logging.basicConfig(level=getattr(logging, level.upper(), logging.INFO), handlers=handlers, force=True, format="%(message)s")

    def _render(logger, name, event_dict):  # console vs jsonl chosen per handler is overkill; keep JSON in file, KV on console
        return structlog.processors.JSONRenderer()(logger, name, event_dict)

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.dev.ConsoleRenderer(colors=sys.stderr.isatty()) if run_dir is None else _render,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(getattr(logging, level.upper(), logging.INFO)),
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=False,
    )
    _configured = True


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    if not _configured:
        configure_logging()
    return structlog.get_logger(name)  # type: ignore[return-value]
