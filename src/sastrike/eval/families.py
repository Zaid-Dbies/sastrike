"""Single category-family vocabulary for Sastrike.

`sastrike.eval.score` (does a finding's category agree with a ground-truth entry's category?) and
`sastrike.agents.clusters` (do two findings belong in the same root-cause review unit?) each grew their
own copy of "these category names mean the same defect" and the two tables drifted (`crypto` vs
`weak-crypto`, `debug-code` vs `debug-leak` vs `info-leak`, `code-injection` vs `command-injection`,
`insecure-upload` vs `file-upload`). This module is now the only
place the table is defined; both callers import it.
"""

from __future__ import annotations

# Categories that name the same underlying defect from different engines'/models' points of view. A
# finding labelled with any member of a set is considered to agree with a ground-truth entry (or another
# finding) labelled with any other member of that same set.
FAMILIES: list[set[str]] = [
    {"sqli", "nosql", "nosqli"},
    {"xss", "xss-stored", "xss-reflected", "raw_html"},
    {"idor", "broken-access-control", "missing-auth", "authz", "access-control"},
    {"mass-assignment"},
    {"open-redirect"},
    {"ssrf"},
    {"path-traversal", "lfi", "file-upload", "insecure-upload", "file_read", "file_write"},
    {"command-injection", "shell", "code-injection", "eval"},
    {"deserialization", "xxe"},
    {"secret", "hardcoded-secret"},
    {"csrf"},
    {"debug-leak", "debug-code", "info-leak", "information-disclosure"},
    {"weak-crypto", "crypto"},
    {"rate-limit"},
    {"dependency"},
    {"redos"},
    {"cookie-flags"},
]

# One canonical short label per family, same order as FAMILIES — what `agents/clusters.py`'s
# `category_family()` historically returned as a clustering/dedupe grouping key (never shown to a
# human as-is). Kept stable so cluster ids computed from it don't shift across this refactor.
_CANONICAL_NAME: list[str] = [
    "sqli",
    "xss",
    "access",
    "mass-assignment",
    "open-redirect",
    "ssrf",
    "path",
    "command-injection",
    "deserialization",
    "secret",
    "csrf",
    "info",
    "crypto",
    "rate-limit",
    "dependency",
    "redos",
    "cookie-flags",
]

_MEMBER_TO_INDEX: dict[str, int] = {member: i for i, members in enumerate(FAMILIES) for member in members}


def family(category: str) -> frozenset[str]:
    """Every category name that means the same defect as `category` (including itself). A category not
    in any table entry is its own singleton family, so an exact-string match still works for it."""
    c = (category or "").lower()
    idx = _MEMBER_TO_INDEX.get(c)
    if idx is None:
        return frozenset({c})
    return frozenset(FAMILIES[idx])


def family_name(category: str) -> str:
    """A canonical short grouping key for `category`'s family (root-cause clustering / dedupe). A
    category not in any table entry falls back to itself, lowercased."""
    c = (category or "").lower()
    idx = _MEMBER_TO_INDEX.get(c)
    if idx is None:
        return c
    return _CANONICAL_NAME[idx]
