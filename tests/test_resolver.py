from __future__ import annotations

from pathlib import Path

import pytest

from sastrike.contracts.codeindex import Reference, ReferenceKind, Symbol, SymbolKind
from sastrike.contracts.finding import Location
from sastrike.contracts.index import Language, Stack
from sastrike.index.db import CodeIndexDB
from sastrike.index.resolver import resolve_references


@pytest.fixture
def db(tmp_path: Path) -> CodeIndexDB:
    d = CodeIndexDB(tmp_path / "index.sqlite")
    yield d
    d.close()


def _sym(id_: str, name: str, qn: str, kind: SymbolKind = SymbolKind.CLASS, file: str = "a.php",
         line: int = 1, parent_id: str | None = None) -> Symbol:
    return Symbol(
        id=id_, stack=Stack.PHP_LARAVEL, language=Language.PHP, kind=kind, name=name, qualified_name=qn,
        location=Location(path=file, start_line=line), parent_id=parent_id, parser="treesitter",
    )


def test_unique_simple_name_resolution(db: CodeIndexDB) -> None:
    target = _sym("s1", "helper", "app.util.helper", kind=SymbolKind.FUNCTION, file="app/util.php")
    db.upsert_symbols([target])
    ref = Reference(id="r1", kind=ReferenceKind.CALL, from_symbol_id=None, target_name="helper",
                     location=Location(path="app/main.php", start_line=2))
    db.upsert_references([ref])

    counts = resolve_references(db)
    assert counts["resolved"] == 1
    assert counts["unresolved"] == 0
    resolved = db.references_to(target_name="helper")
    assert resolved[0].target_symbol_id == "s1"


def test_ambiguous_simple_name_stays_unresolved(db: CodeIndexDB) -> None:
    db.upsert_symbols([
        _sym("s1", "run", "app.a.run", kind=SymbolKind.FUNCTION, file="app/a.php"),
        _sym("s2", "run", "app.b.run", kind=SymbolKind.FUNCTION, file="app/b.php"),
    ])
    ref = Reference(id="r1", kind=ReferenceKind.CALL, from_symbol_id=None, target_name="run",
                     location=Location(path="app/c.php", start_line=1))
    db.upsert_references([ref])

    counts = resolve_references(db)
    assert counts["unresolved"] == 1
    assert db.references_to(target_name="run")[0].target_symbol_id is None


def test_php_use_alias_resolution(db: CodeIndexDB) -> None:
    model = _sym("cls1", "User", "App\\Models\\User", kind=SymbolKind.CLASS, file="app/Models/User.php")
    db.upsert_symbols([model])
    import_ref = Reference(id="imp1", kind=ReferenceKind.IMPORT, from_symbol_id=None,
                            target_name="App\\Models\\User", args_summary="U",
                            location=Location(path="app/Http/Controllers/UserController.php", start_line=3))
    new_ref = Reference(id="r1", kind=ReferenceKind.NEW, from_symbol_id=None, target_name="U",
                         location=Location(path="app/Http/Controllers/UserController.php", start_line=10))
    db.upsert_references([import_ref, new_ref])

    counts = resolve_references(db)
    assert counts["resolved"] == 1  # the NEW ref; the IMPORT ref itself is not resolved
    assert db.references_to(target_name="U")[0].target_symbol_id == "cls1"


def test_static_call_resolves_class_then_method(db: CodeIndexDB) -> None:
    cls = _sym("cls1", "Foo", "App\\Foo", kind=SymbolKind.CLASS, file="app/Foo.php")
    method = _sym("m1", "bar", "App\\Foo::bar", kind=SymbolKind.METHOD, file="app/Foo.php", line=5, parent_id="cls1")
    db.upsert_symbols([cls, method])
    ref = Reference(id="r1", kind=ReferenceKind.STATIC_ACCESS, from_symbol_id=None, target_name="Foo::bar",
                     location=Location(path="app/Bar.php", start_line=2))
    db.upsert_references([ref])

    counts = resolve_references(db)
    assert counts["resolved"] == 1
    assert db.references_to(target_name="Foo::bar")[0].target_symbol_id == "m1"


def test_exact_qualified_match(db: CodeIndexDB) -> None:
    cls = _sym("cls1", "DB", "Illuminate\\Support\\Facades\\DB", kind=SymbolKind.CLASS, file="vendor/DB.php")
    db.upsert_symbols([cls])
    ref = Reference(id="r1", kind=ReferenceKind.CALL, from_symbol_id=None,
                     target_name="Illuminate\\Support\\Facades\\DB",
                     location=Location(path="app/Foo.php", start_line=1))
    db.upsert_references([ref])
    counts = resolve_references(db)
    assert counts["resolved"] == 1


def test_no_references_is_noop(db: CodeIndexDB) -> None:
    counts = resolve_references(db)
    assert counts == {"resolved": 0, "unresolved": 0}
