"""compute: per-file CoverageEntry for the whole analysis set.

Status precedence for an INCLUDED file:
  1. parse-failed  — an indexer already recorded this (EngineResult.coverage, merged into the DB before
     this runs)
  2. analyzed-in-context — the file appears in ≥1 FeatureSlice's file_paths
  3. indexed-only — the file has ≥1 Symbol but isn't reachable from any entry point
  4. unsupported — the file's language has no indexer at all
  5. indexed-only (fallback) — a supported language with zero symbols (e.g. an empty file)
EXCLUDED files are always `skipped` with the analysis-set's exclusion reason.
"""

from __future__ import annotations

from sastrike.contracts.codeindex import CoverageEntry, CoverageStatus
from sastrike.contracts.index import AnalysisSet, Language
from sastrike.index.db import CodeIndexDB
from sastrike.logging import get_logger

log = get_logger(__name__)

# Languages some indexer (tree-sitter, or blade/php-parser in the PHP engine) actually parses.
SUPPORTED_LANGUAGES = {
    Language.PHP, Language.BLADE, Language.PYTHON, Language.JAVASCRIPT, Language.TYPESCRIPT,
    Language.JSX, Language.TSX,
}


def compute(db: CodeIndexDB, aset: AnalysisSet) -> list[CoverageEntry]:
    existing_failed = {c.path: c for c in db.coverage(status=CoverageStatus.PARSE_FAILED.value)}

    symbol_files: dict[str, str] = {}  # path -> parser name (last writer wins, fine for reporting)
    for s in db.symbols():
        symbol_files[s.location.path] = s.parser

    slice_files: dict[str, list[str]] = {}
    for sl in db.slices():
        for p in sl.file_paths:
            slice_files.setdefault(p, []).append(sl.id)

    entries: list[CoverageEntry] = []
    for e in aset.entries:
        if not e.included:
            entries.append(CoverageEntry(
                path=e.path, language=e.language, stack=e.stack, status=CoverageStatus.SKIPPED,
                reason=e.reason.value if e.reason else "excluded",
            ))
            continue

        if e.path in existing_failed:
            pf = existing_failed[e.path]
            entries.append(pf.model_copy(update={"slice_ids": slice_files.get(e.path, [])}))
            continue

        parser = symbol_files.get(e.path)

        if e.path in slice_files:
            entries.append(CoverageEntry(
                path=e.path, language=e.language, stack=e.stack, status=CoverageStatus.ANALYZED_IN_CONTEXT,
                parser=parser, slice_ids=slice_files[e.path],
            ))
            continue

        if parser is not None:
            entries.append(CoverageEntry(
                path=e.path, language=e.language, stack=e.stack, status=CoverageStatus.INDEXED_ONLY, parser=parser,
            ))
            continue

        if e.language not in SUPPORTED_LANGUAGES:
            entries.append(CoverageEntry(
                path=e.path, language=e.language, stack=e.stack, status=CoverageStatus.UNSUPPORTED,
                reason=f"no indexer for language '{e.language.value}'",
            ))
            continue

        # supported language, no symbols recorded, no parse failure recorded (e.g. an empty file)
        entries.append(CoverageEntry(
            path=e.path, language=e.language, stack=e.stack, status=CoverageStatus.INDEXED_ONLY, parser=None,
        ))

    db.upsert_coverage(entries)
    log.info("coverage.computed", count=len(entries))
    return entries
