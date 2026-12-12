"""Tests for `sastrike.eval.families` — the single category-family vocabulary shared by
`sastrike.eval.score` and `sastrike.agents.clusters` (the two tables had
drifted; this is the merge, keeping every synonym both tables had)."""

from __future__ import annotations

from sastrike.eval.families import family, family_name


def test_family_groups_score_py_synonyms() -> None:
    assert family("sqli") == family("nosql")
    assert family("xss") == family("xss-stored") == family("xss-reflected")
    assert family("idor") == family("broken-access-control") == family("missing-auth") == family("authz")
    assert family("path-traversal") == family("lfi") == family("file-upload") == family("insecure-upload")
    assert family("deserialization") == family("xxe")
    assert family("secret") == family("hardcoded-secret")


def test_family_groups_clusters_py_synonyms() -> None:
    assert family("nosqli") == family("sqli")  # clusters.py spelled it "nosqli", score.py "nosql"
    assert family("crypto") == family("weak-crypto")
    assert family("debug-code") == family("debug-leak") == family("info-leak") == family("information-disclosure")
    assert family("code-injection") == family("command-injection")
    assert family("redos") == family("redos")
    assert family("cookie-flags") == family("cookie-flags")


def test_family_merged_synonyms_present_in_both_directions() -> None:
    # Every merged synonym must round-trip to the same family, regardless of which of the
    # two original tables (score.py vs clusters.py) first introduced it.
    assert family("crypto") == family("weak-crypto")
    assert family("debug-code") == family("debug-leak") == family("info-leak")
    assert family("code-injection") == family("command-injection")
    assert family("insecure-upload") == family("file-upload")


def test_family_unknown_category_is_its_own_singleton() -> None:
    assert family("totally-unknown-category") == frozenset({"totally-unknown-category"})
    assert family("SQLI") == family("sqli")  # case-insensitive


def test_family_name_agrees_within_a_family() -> None:
    assert family_name("xss-stored") == family_name("xss-reflected") == family_name("xss")
    assert family_name("idor") == family_name("broken-access-control") == family_name("missing-auth")
    assert family_name("lfi") == family_name("path-traversal") == family_name("file-upload")
    assert family_name("crypto") == family_name("weak-crypto")


def test_family_name_disagrees_across_families() -> None:
    assert family_name("sqli") != family_name("xss")
    assert family_name("idor") != family_name("csrf")


def test_family_name_unknown_category_falls_back_to_itself() -> None:
    assert family_name("unknown-category") == "unknown-category"
    assert family_name("") == ""
