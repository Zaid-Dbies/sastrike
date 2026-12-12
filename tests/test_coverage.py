from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.contracts.codeindex import (
    CoverageEntry,
    CoverageStatus,
    FeatureSlice,
    Symbol,
    SymbolKind,
)
from sastrike.contracts.finding import Location
from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, ExclusionReason, Language, Stack
from sastrike.index.coverage import compute
from sastrike.index.db import CodeIndexDB


@pytest.fixture
def db(tmp_path: Path) -> CodeIndexDB:
    d = CodeIndexDB(tmp_path / "index.sqlite")
    yield d
    d.close()


def _entry(path: str, language: Language, included: bool = True, reason: ExclusionReason | None = None) -> AnalysisSetEntry:
    return AnalysisSetEntry(path=path, size_bytes=10, language=language, stack=Stack.PHP_LARAVEL, included=included,
                             reason=reason, est_tokens=10)


def _aset(entries: list[AnalysisSetEntry]) -> AnalysisSet:
    return AnalysisSet(
        target_root="/x", stacks=[], entries=entries, included_files=sum(1 for e in entries if e.included),
        included_bytes=1, included_tokens=1, excluded_files=sum(1 for e in entries if not e.included),
        excluded_by_reason={}, rules_source="test",
    )


def test_skipped_excluded_file(db: CodeIndexDB) -> None:
    entries = [_entry("vendor/foo.php", Language.PHP, included=False, reason=ExclusionReason.VENDOR)]
    result = compute(db, _aset(entries))
    assert result[0].status == CoverageStatus.SKIPPED
    assert result[0].reason == "vendor"


def test_unsupported_language(db: CodeIndexDB) -> None:
    entries = [_entry("public/logo.png", Language.OTHER)]
    result = compute(db, _aset(entries))
    assert result[0].status == CoverageStatus.UNSUPPORTED


def test_indexed_only_when_symbols_but_no_slice(db: CodeIndexDB) -> None:
    db.upsert_symbols([Symbol(
        id="s1", stack=Stack.PHP_LARAVEL, language=Language.PHP, kind=SymbolKind.CLASS, name="Foo",
        qualified_name="Foo", location=Location(path="app/Foo.php", start_line=1), parser="treesitter",
    )])
    entries = [_entry("app/Foo.php", Language.PHP)]
    result = compute(db, _aset(entries))
    assert result[0].status == CoverageStatus.INDEXED_ONLY
    assert result[0].parser == "treesitter"


def test_analyzed_in_context_when_in_slice(db: CodeIndexDB) -> None:
    db.upsert_symbols([Symbol(
        id="s1", stack=Stack.PHP_LARAVEL, language=Language.PHP, kind=SymbolKind.CLASS, name="Foo",
        qualified_name="Foo", location=Location(path="app/Foo.php", start_line=1), parser="treesitter",
    )])
    db.upsert_slices([FeatureSlice(
        id="sl1", name="test slice", stack=Stack.PHP_LARAVEL, root_ids=["r1"], symbol_ids=["s1"],
        file_paths=["app/Foo.php"], taint_node_ids=[], flow_ids=[], est_tokens=10, depth=1,
    )])
    entries = [_entry("app/Foo.php", Language.PHP)]
    result = compute(db, _aset(entries))
    assert result[0].status == CoverageStatus.ANALYZED_IN_CONTEXT
    assert result[0].slice_ids == ["sl1"]


def test_parse_failed_from_indexer_is_preserved(db: CodeIndexDB) -> None:
    db.upsert_coverage([CoverageEntry(
        path="app/Bad.php", language=Language.PHP, stack=Stack.PHP_LARAVEL, status=CoverageStatus.PARSE_FAILED,
        parser="treesitter", reason="42/50 error bytes",
    )])
    entries = [_entry("app/Bad.php", Language.PHP)]
    result = compute(db, _aset(entries))
    assert result[0].status == CoverageStatus.PARSE_FAILED
    assert result[0].reason == "42/50 error bytes"


def test_empty_supported_file_falls_back_to_indexed_only(db: CodeIndexDB) -> None:
    entries = [_entry("app/Empty.php", Language.PHP)]
    result = compute(db, _aset(entries))
    assert result[0].status == CoverageStatus.INDEXED_ONLY
    assert result[0].parser is None


def test_upserts_into_db(db: CodeIndexDB) -> None:
    entries = [_entry("app/Foo.php", Language.PHP)]
    compute(db, _aset(entries))
    assert len(db.coverage()) == 1
    assert db.coverage(status="indexed-only")[0].path == "app/Foo.php"
