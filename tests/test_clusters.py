from __future__ import annotations

from sastrike.agents.clusters import Cluster, category_family, cluster_findings
from sastrike.contracts.finding import (
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    Location,
    Severity,
    compute_fingerprints,
)


def _finding(
    *,
    engine: Engine,
    path: str = "app/Http/Controllers/UserController.php",
    line: int = 16,
    symbol: str | None = "App\\Http\\Controllers\\UserController::show",
    category: str = "sqli",
    cwe: str = "CWE-89",
    snippet: str = "DB::select('... ' . $id)",
    status: FindingStatus = FindingStatus.VALIDATED,
    rule_id: str = "rule.sqli",
) -> Finding:
    fp, fp_loc = compute_fingerprints(category=category, cwe=cwe, path=path, symbol=symbol, snippet=snippet, start_line=line)
    return Finding(
        id=f"id-{engine}-{line}-{snippet[:8]}",
        fingerprint=fp,
        fingerprint_loc=fp_loc,
        engine=engine,
        rule_id=rule_id,
        category=category,
        title="finding",
        description="desc",
        cwe=cwe,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path=path, start_line=line, symbol=symbol),
        snippet=snippet,
        status=status,
        run_id="run-1",
    )


def test_category_family_groups_related_categories() -> None:
    assert category_family("xss-stored") == category_family("xss-reflected") == category_family("xss")
    assert category_family("idor") == category_family("broken-access-control") == category_family("missing-auth")
    assert category_family("lfi") == category_family("path-traversal") == category_family("file-upload")
    assert category_family("unknown-category") == "unknown-category"


def test_findings_on_same_symbol_and_family_cluster_together() -> None:
    a = _finding(engine=Engine.OPENGREP, snippet="A")
    b = _finding(engine=Engine.AI_SAST, snippet="B")
    clusters = cluster_findings([a, b])
    assert len(clusters) == 1
    assert {f.id for f in clusters[0].findings} == {a.id, b.id}


def test_different_symbols_or_files_do_not_cluster() -> None:
    a = _finding(engine=Engine.OPENGREP, symbol="A::x")
    b = _finding(engine=Engine.OPENGREP, symbol="B::y")
    c = _finding(engine=Engine.OPENGREP, path="other.php")
    clusters = cluster_findings([a, b, c])
    assert len(clusters) == 3


def test_different_category_family_does_not_cluster_even_at_same_location() -> None:
    a = _finding(engine=Engine.OPENGREP, category="sqli", cwe="CWE-89")
    b = _finding(engine=Engine.OPENGREP, category="xss", cwe="CWE-79")
    clusters = cluster_findings([a, b])
    assert len(clusters) == 2


def test_no_symbol_falls_back_to_line_window_of_7() -> None:
    a = _finding(engine=Engine.OPENGREP, symbol=None, line=100)
    b = _finding(engine=Engine.OPENGREP, symbol=None, line=103, snippet="different snippet text")  # same //7 bucket
    c = _finding(engine=Engine.OPENGREP, symbol=None, line=200, snippet="far away")  # different bucket
    clusters = cluster_findings([a, b, c])
    assert len(clusters) == 2
    sizes = sorted(len(cl.findings) for cl in clusters)
    assert sizes == [1, 2]


def test_rejected_and_dropped_findings_are_excluded() -> None:
    ok = _finding(engine=Engine.OPENGREP, status=FindingStatus.VALIDATED)
    rejected = _finding(engine=Engine.AI_SAST, status=FindingStatus.REJECTED, snippet="rej")
    dropped = _finding(engine=Engine.AI_SAST, status=FindingStatus.DROPPED, snippet="drop")
    clusters = cluster_findings([ok, rejected, dropped])
    assert len(clusters) == 1
    assert [f.id for f in clusters[0].findings] == [ok.id]


def test_members_sorted_deterministic_engines_before_ai() -> None:
    ai = _finding(engine=Engine.AI_SAST, line=10, snippet="ai one")
    engine_finding = _finding(engine=Engine.OPENGREP, line=12, snippet="engine one")
    clusters = cluster_findings([ai, engine_finding])
    assert len(clusters) == 1
    members = clusters[0].findings
    assert members[0].engine == Engine.OPENGREP
    assert members[1].engine == Engine.AI_SAST


def test_cluster_id_is_deterministic_sha1_of_key() -> None:
    a = _finding(engine=Engine.OPENGREP)
    clusters1 = cluster_findings([a])
    clusters2 = cluster_findings([a])
    assert clusters1[0].id == clusters2[0].id
    assert len(clusters1[0].id) == 40  # sha1 hex digest length

    other = _finding(engine=Engine.OPENGREP, path="different.php")
    clusters3 = cluster_findings([other])
    assert clusters3[0].id != clusters1[0].id


def test_cluster_helper_properties() -> None:
    a = _finding(engine=Engine.OPENGREP)
    cluster = cluster_findings([a])[0]
    assert isinstance(cluster, Cluster)
    assert cluster.path == a.location.path
    assert cluster.family == category_family(a.category)
    assert cluster.canonical.id == a.id
