"""SnippetSource: every engine/index snippet is taken from the REDACTED view, never the original file.

Engines must run over the original tree, so whatever they emit (a finding's snippet, a taint node's
snippet, a Bandit `issue_text` quoting a password) can carry a raw secret. `SnippetSource` re-reads the
same line numbers from `runs/<id>/redacted/<path>` — the redactor is line-preserving, so line N there is
line N of the original — and `scrub_finding` / `scrub_taint_node` apply that to an engine's output before
it is stored. A file that has no redacted view (excluded from the analysis set: tests, vendor, secret
files, …) gets the placeholder `NOT_IN_ANALYSIS_SET`, never its text. The original snippet survives only
as `extra["original_snippet_sha256"]` (a hash, for local SARIF diffing).

An included file whose redacted copy was not written this run (INCREMENTAL mode only redacts changed
files; `sastrike index` has no redaction step) is redacted in memory on first use — same Redactor, same
text as the copy would have held.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Any

from sastrike.config import RedactionConfig
from sastrike.contracts.codeindex import TaintNode
from sastrike.contracts.finding import Finding
from sastrike.redaction.redactor import Redactor

NOT_IN_ANALYSIS_SET = "<REDACTED:not-in-analysis-set>"
VIEW_REDACTED = "redacted"
VIEW_NOT_IN_SET = "not-in-analysis-set"

_FINDING_SNIPPET_MAX = 4000
_FLOW_STEP_SNIPPET_MAX = 2000
_TAINT_SNIPPET_MAX = 1000


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class SnippetSource:
    def __init__(
        self,
        redacted_root: Path,
        *,
        target_root: Path | None = None,
        included: Iterable[str] | None = None,
        redactor: Redactor | None = None,
    ) -> None:
        self._redacted_root = Path(redacted_root)
        self._target_root = Path(target_root) if target_root is not None else None
        self._included = set(included) if included is not None else set()
        self._redactor = redactor or Redactor(RedactionConfig())
        self._cache: dict[str, list[str] | None] = {}

    @classmethod
    def for_context(cls, ctx: Any, redactor: Redactor | None = None) -> SnippetSource:
        """From an EngineContext (or anything with run_dir / target_root / aset)."""
        return cls(
            Path(ctx.run_dir) / "redacted",
            target_root=Path(ctx.target_root),
            included=(e.path for e in ctx.aset.entries if e.included),
            redactor=redactor,
        )

    # ------------------------------------------------------------ reading the view
    def _view_lines(self, path: str) -> list[str] | None:
        if path in self._cache:
            return self._cache[path]
        lines = self._load(path)
        self._cache[path] = lines
        return lines

    def _load(self, path: str) -> list[str] | None:
        rel = PurePosixPath(path)
        if not path or rel.is_absolute() or ".." in rel.parts or "\\" in path:
            return None
        copy = _contained(self._redacted_root, path)
        if copy is not None:
            return copy.read_text(encoding="utf-8", errors="replace").split("\n")
        if path in self._included and self._target_root is not None:
            original = _contained(self._target_root, path)
            if original is not None:
                text = original.read_text(encoding="utf-8", errors="replace")
                return self._redactor.redact_text(text).redacted_text.split("\n")
        return None

    def in_view(self, path: str) -> bool:
        return self._view_lines(path) is not None

    def view(self, path: str) -> str:
        return VIEW_REDACTED if self.in_view(path) else VIEW_NOT_IN_SET

    def line(self, path: str, n: int) -> str:
        return self.lines(path, n, n)

    def lines(self, path: str, start: int, end: int | None = None) -> str:
        """Lines start..end (1-based, inclusive) of the redacted view; "" if out of range;
        `NOT_IN_ANALYSIS_SET` if the file has no redacted view."""
        view = self._view_lines(path)
        if view is None:
            return NOT_IN_ANALYSIS_SET
        end = max(start, end or start)
        if not 1 <= start <= len(view):
            return ""
        return "\n".join(view[start - 1 : min(end, len(view))])

    # ------------------------------------------------------------ scrubbing engine output
    def redact_free_text(self, text: str) -> str:
        return self._redactor.redact_text(text).redacted_text

    def _snippet_at(self, path: str, start: int, end: int | None, original: str, limit: int) -> str:
        snippet = self.lines(path, start, end)
        if original == original.strip():
            snippet = snippet.strip()  # the emitter stripped its line (Bandit, taint nodes): keep that shape
        return snippet[:limit]

    def scrub_finding(self, f: Finding) -> Finding:
        """Snippet (and every flow-step snippet) from the redacted view; title, description and string
        values in `extra` through the redactor. Idempotent: a finding that already carries
        `original_snippet_sha256` keeps its snippet."""
        extra = {k: self._scrub_value(v) for k, v in f.extra.items()}
        update: dict[str, Any] = {
            "title": self.redact_free_text(f.title),
            "description": self.redact_free_text(f.description),
        }
        if "original_snippet_sha256" not in f.extra:
            extra["original_snippet_sha256"] = sha256_text(f.snippet)
            update["snippet"] = self._snippet_at(
                f.location.path, f.location.start_line, f.location.end_line, f.snippet, _FINDING_SNIPPET_MAX
            )
        extra["view"] = self.view(f.location.path)
        update["extra"] = extra
        if f.flow:
            update["flow"] = [
                step.model_copy(update={"snippet": self._snippet_at(
                    step.location.path, step.location.start_line, step.location.end_line, step.snippet,
                    _FLOW_STEP_SNIPPET_MAX,
                )})
                for step in f.flow
            ]
        return f.model_copy(update=update)

    def scrub_taint_node(self, node: TaintNode) -> TaintNode:
        snippet = self._snippet_at(
            node.location.path, node.location.start_line, node.location.end_line, node.snippet, _TAINT_SNIPPET_MAX
        )
        return node.model_copy(update={"snippet": snippet})

    def _scrub_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_free_text(value)
        if isinstance(value, dict):
            return {k: self._scrub_value(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._scrub_value(v) for v in value]
        return value


def _contained(root: Path, rel: str) -> Path | None:
    """`root/rel` if it is a regular file that resolves inside `root` (no symlink escape)."""
    try:
        resolved_root = root.resolve()
        candidate = (root / rel).resolve()
        candidate.relative_to(resolved_root)
    except (OSError, ValueError):
        return None
    return candidate if candidate.is_file() else None
