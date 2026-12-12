"""Applying THE fingerprint recipe (contracts.finding.compute_fingerprints) to a finished Finding.

Every emitter calls `finalize_fingerprint` as its last step — after category/CWE/severity are settled
and after the snippet has been re-taken from the redacted view — and before the finding is appended to
findings.jsonl. The inputs come from the finding's FINAL fields plus two trusted sources:

- the real line at `location.start_line`, read from the redacted view (`SnippetSource`), never the
  emitter's or the model's own snippet; and
- the enclosing symbol from the code index (`index.db.enclosing_symbol`), never a model-chosen name.

SCA findings additionally hash their primary advisory id and `package@version` (from `extra`).
`fingerprint_is_final` recomputes and compares — the "applied last" check the tests use.
"""

from __future__ import annotations

from typing import Any

from sastrike.contracts.finding import Finding, Fingerprints, compute_fingerprints
from sastrike.index.db import enclosing_symbol
from sastrike.redaction.snippets import NOT_IN_ANALYSIS_SET

EXTRA_LINE_SOURCE = "fingerprint_line_source"


def _sca_identity(f: Finding) -> tuple[str | None, str | None]:
    ids = f.extra.get("advisory_ids") or []
    advisory = ids[0] if ids and isinstance(ids[0], str) else None
    pkg, ver = f.extra.get("package"), f.extra.get("version")
    package = f"{pkg}@{ver or ''}" if pkg else None
    return advisory, package


def fingerprints_for(f: Finding, *, snippets: Any = None, db: Any = None) -> Fingerprints:
    """The recipe's inputs, taken from `f`'s final fields. `snippets` is a `redaction.snippets.
    SnippetSource` (or None when no redacted view exists — the finding's own snippet then stands in,
    recorded as line_source='snippet'); `db` is the code index (or None → no symbol)."""
    path, line = f.location.path, f.location.start_line
    real_line: str | None = None
    snippet: str | None = None if f.snippet == NOT_IN_ANALYSIS_SET else f.snippet
    if snippets is not None:
        snippet = None  # a redacted view exists: never fall back to emitter/model text
        if snippets.in_view(path):
            real_line = snippets.line(path, line)
    symbol = None
    if db is not None:
        sym = enclosing_symbol(db, path, line)
        symbol = (sym.qualified_name or sym.name) if sym is not None else None
    advisory, package = _sca_identity(f)
    return compute_fingerprints(
        category=f.category, cwe=f.cwe, path=path, start_line=line, rule_id=f.rule_id,
        advisory_id=advisory, package=package, real_line=real_line, symbol=symbol, snippet=snippet,
    )


def finalize_fingerprint(f: Finding, *, snippets: Any = None, db: Any = None) -> Finding:
    fps = fingerprints_for(f, snippets=snippets, db=db)
    return f.model_copy(update={
        "fingerprint": fps[0],
        "fingerprint_loc": fps[1],
        "extra": {**f.extra, EXTRA_LINE_SOURCE: fps.line_source},
    })


def fingerprint_is_final(f: Finding, *, snippets: Any = None, db: Any = None) -> bool:
    """True iff `f`'s stored fingerprints equal a recomputation from its final fields."""
    fps = fingerprints_for(f, snippets=snippets, db=db)
    return (f.fingerprint, f.fingerprint_loc) == (fps[0], fps[1])
