"""Category / CWE / OWASP-2021 normalization shared by SARIF import and export.

`category_for()` is CWE-first: if the rule metadata gives us a CWE we trust it and look the category up
in `CWE_TO_CATEGORY` (falls back to a keyword match over the rule id + tags if the CWE isn't one we
know). If there is no CWE at all, we go straight to the keyword table.

`owasp_for(cwe)` maps a CWE to an OWASP Top 10 2021 category id (`A0X:2021`) using a table of the ~40
most common web-app CWEs. Unknown CWEs return None — we never guess an OWASP category we can't justify.
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------------------- CWE -> category
# Keys are canonical "CWE-<n>" strings. Values are Sastrike's normalized category vocabulary (lowercase,
# hyphenated), matching what Finding.category expects, e.g. 'sqli', 'xss', 'secret'.
CWE_TO_CATEGORY: dict[str, str] = {
    "CWE-89": "sqli",
    "CWE-564": "sqli",
    "CWE-943": "nosqli",
    "CWE-943-nosql": "nosqli",
    "CWE-79": "xss",
    "CWE-80": "xss",
    "CWE-83": "xss",
    "CWE-87": "xss",
    "CWE-352": "csrf",
    "CWE-918": "ssrf",
    "CWE-22": "path-traversal",
    "CWE-23": "path-traversal",
    "CWE-36": "path-traversal",
    "CWE-73": "path-traversal",
    "CWE-78": "command-injection",
    "CWE-77": "command-injection",
    "CWE-88": "command-injection",
    "CWE-94": "code-injection",
    "CWE-95": "code-injection",
    "CWE-502": "deserialization",
    "CWE-915": "mass-assignment",
    "CWE-1321": "prototype-pollution",
    "CWE-601": "open-redirect",
    "CWE-798": "secret",
    "CWE-259": "secret",
    "CWE-321": "crypto",
    "CWE-326": "crypto",
    "CWE-327": "crypto",
    "CWE-328": "crypto",
    "CWE-330": "crypto",
    "CWE-916": "crypto",
    "CWE-295": "tls",
    "CWE-319": "tls",
    "CWE-611": "xxe",
    "CWE-776": "xxe",
    "CWE-090": "ldap-injection",
    "CWE-90": "ldap-injection",
    "CWE-643": "xpath-injection",
    "CWE-434": "insecure-upload",
    "CWE-284": "access-control",
    "CWE-285": "access-control",
    "CWE-862": "access-control",
    "CWE-863": "access-control",
    "CWE-639": "idor",
    "CWE-306": "missing-auth",
    "CWE-307": "brute-force",
    "CWE-799": "rate-limit",
    "CWE-798-hardcoded": "secret",
    "CWE-209": "info-leak",
    "CWE-200": "info-leak",
    "CWE-489": "debug-code",
    "CWE-532": "log-exposure",
    "CWE-1004": "cookie-flags",
    "CWE-614": "cookie-flags",
    "CWE-352-csrf": "csrf",
    "CWE-770": "resource-exhaustion",
    "CWE-400": "resource-exhaustion",
    "CWE-190": "integer-overflow",
    "CWE-476": "null-deref",
    "CWE-502-deser": "deserialization",
    "CWE-1236": "csv-injection",
    "CWE-95-eval": "code-injection",
    "CWE-347": "signature-verification",
    "CWE-338": "crypto",
    "CWE-916-hash": "crypto",
    "CWE-269": "privilege-management",
    "CWE-732": "permissions",
    "CWE-668": "resource-exposure",
    "CWE-829": "untrusted-include",
    "CWE-worker-1333": "redos",
    "CWE-1333": "redos",
    "CWE-113": "header-injection",
    "CWE-93": "header-injection",
}

# ---------------------------------------------------------------------------------------- CWE -> OWASP 2021
CWE_TO_OWASP: dict[str, str] = {
    # A01:2021 - Broken Access Control
    "CWE-22": "A01:2021",
    "CWE-23": "A01:2021",
    "CWE-36": "A01:2021",
    "CWE-73": "A01:2021",
    "CWE-284": "A01:2021",
    "CWE-285": "A01:2021",
    "CWE-639": "A01:2021",
    "CWE-862": "A01:2021",
    "CWE-863": "A01:2021",
    "CWE-352": "A01:2021",
    "CWE-441": "A01:2021",
    # A02:2021 - Cryptographic Failures
    "CWE-259": "A02:2021",
    "CWE-295": "A02:2021",
    "CWE-319": "A02:2021",
    "CWE-321": "A02:2021",
    "CWE-326": "A02:2021",
    "CWE-327": "A02:2021",
    "CWE-328": "A02:2021",
    "CWE-330": "A02:2021",
    "CWE-338": "A02:2021",
    "CWE-916": "A02:2021",
    "CWE-347": "A02:2021",
    # A03:2021 - Injection
    "CWE-20": "A03:2021",
    "CWE-77": "A03:2021",
    "CWE-78": "A03:2021",
    "CWE-79": "A03:2021",
    "CWE-80": "A03:2021",
    "CWE-83": "A03:2021",
    "CWE-87": "A03:2021",
    "CWE-88": "A03:2021",
    "CWE-89": "A03:2021",
    "CWE-90": "A03:2021",
    "CWE-91": "A03:2021",
    "CWE-93": "A03:2021",
    "CWE-94": "A03:2021",
    "CWE-95": "A03:2021",
    "CWE-113": "A03:2021",
    "CWE-564": "A03:2021",
    "CWE-643": "A03:2021",
    "CWE-943": "A03:2021",
    "CWE-1236": "A03:2021",
    # A04:2021 - Insecure Design
    "CWE-1333": "A04:2021",
    "CWE-799": "A04:2021",
    # A05:2021 - Security Misconfiguration
    "CWE-16": "A05:2021",
    "CWE-611": "A05:2021",
    "CWE-776": "A05:2021",
    "CWE-732": "A05:2021",
    "CWE-1004": "A05:2021",
    "CWE-614": "A05:2021",
    "CWE-489": "A05:2021",
    "CWE-209": "A05:2021",
    "CWE-200": "A05:2021",
    "CWE-668": "A05:2021",
    # A06:2021 - Vulnerable and Outdated Components (SCA territory)
    "CWE-1104": "A06:2021",
    "CWE-937": "A06:2021",
    # A07:2021 - Identification and Authentication Failures
    "CWE-306": "A07:2021",
    "CWE-307": "A07:2021",
    "CWE-287": "A07:2021",
    "CWE-384": "A07:2021",
    "CWE-613": "A07:2021",
    # A08:2021 - Software and Data Integrity Failures
    "CWE-502": "A08:2021",
    "CWE-915": "A08:2021",
    "CWE-829": "A08:2021",
    "CWE-1321": "A08:2021",
    # A09:2021 - Security Logging and Monitoring Failures
    "CWE-532": "A09:2021",
    "CWE-778": "A09:2021",
    # A10:2021 - Server-Side Request Forgery (SSRF)
    "CWE-918": "A10:2021",
    # Sensitive-data / secrets — treated as A02 (crypto/secrets handling)
    "CWE-798": "A02:2021",
    "CWE-269": "A01:2021",
    "CWE-190": "A03:2021",
    "CWE-476": "A04:2021",
    "CWE-400": "A04:2021",
    "CWE-770": "A04:2021",
}

_CWE_RE = re.compile(r"cwe[\s:_-]*(\d+)", re.IGNORECASE)


def normalize_cwe(raw: str | int | None) -> str | None:
    """Accepts 'CWE-89', '89', 'cwe:89', 'CWE-89: SQL Injection', 89 -> 'CWE-89'. None if unparseable."""
    if raw is None:
        return None
    s = str(raw)
    m = _CWE_RE.search(s)
    if m:
        return f"CWE-{int(m.group(1))}"
    if s.strip().isdigit():
        return f"CWE-{int(s.strip())}"
    return None


# ---------------------------------------------------------------------------------- rule-id/tag keyword table
# Order matters: first match wins. Checked against rule_id + tags, lowercased, with separators normalized.
_KEYWORD_TABLE: list[tuple[str, str]] = [
    ("sqli", "sqli"),
    ("sql-injection", "sqli"),
    ("sql_injection", "sqli"),
    ("nosqli", "nosqli"),
    ("nosql-injection", "nosqli"),
    ("xss", "xss"),
    ("cross-site-scripting", "xss"),
    ("csrf", "csrf"),
    ("cross-site-request-forgery", "csrf"),
    ("ssrf", "ssrf"),
    ("server-side-request-forgery", "ssrf"),
    ("path-traversal", "path-traversal"),
    ("path_traversal", "path-traversal"),
    ("directory-traversal", "path-traversal"),
    ("lfi", "path-traversal"),
    ("command-injection", "command-injection"),
    ("command_injection", "command-injection"),
    ("os-command", "command-injection"),
    ("shell-injection", "command-injection"),
    ("code-injection", "code-injection"),
    ("eval", "code-injection"),
    ("deserialization", "deserialization"),
    ("unserialize", "deserialization"),
    ("pickle", "deserialization"),
    ("mass-assignment", "mass-assignment"),
    ("mass_assignment", "mass-assignment"),
    ("prototype-pollution", "prototype-pollution"),
    ("open-redirect", "open-redirect"),
    ("open_redirect", "open-redirect"),
    ("secret", "secret"),
    ("hardcoded-credentials", "secret"),
    ("hardcoded-password", "secret"),
    ("api-key", "secret"),
    ("crypto", "crypto"),
    ("weak-hash", "crypto"),
    ("weak-crypto", "crypto"),
    ("insecure-cipher", "crypto"),
    ("md5", "crypto"),
    ("xxe", "xxe"),
    ("xml-external-entity", "xxe"),
    ("ldap-injection", "ldap-injection"),
    ("xpath-injection", "xpath-injection"),
    ("insecure-upload", "insecure-upload"),
    ("file-upload", "insecure-upload"),
    ("idor", "idor"),
    ("insecure-direct-object", "idor"),
    ("access-control", "access-control"),
    ("authz", "access-control"),
    ("missing-auth", "missing-auth"),
    ("csrf-exempt", "csrf"),
    ("debug", "debug-code"),
    ("info-leak", "info-leak"),
    ("information-disclosure", "info-leak"),
    ("log-injection", "log-exposure"),
    ("cookie", "cookie-flags"),
    ("redos", "redos"),
    ("regex-dos", "redos"),
    ("dependency", "dependency"),
    ("vulnerable-dependency", "dependency"),
    ("dom-xss", "xss"),
    ("dangerouslysetinnerhtml", "xss"),
    ("innerhtml", "xss"),
    ("document-write", "xss"),
    ("template-injection", "code-injection"),
    ("ssti", "code-injection"),
]


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def category_for(rule_id: str, tags: list[str] | None = None, cwe: str | None = None) -> str:
    """CWE first (trusted), then a keyword match over rule_id + tags, else 'other'."""
    norm_cwe = normalize_cwe(cwe)
    if norm_cwe and norm_cwe in CWE_TO_CATEGORY:
        return CWE_TO_CATEGORY[norm_cwe]

    haystack = _norm(rule_id or "")
    for tag in tags or []:
        haystack += "-" + _norm(tag)

    for keyword, category in _KEYWORD_TABLE:
        if _norm(keyword) in haystack:
            return category

    return "other"


def owasp_for(cwe: str | None) -> str | None:
    norm_cwe = normalize_cwe(cwe)
    if norm_cwe is None:
        return None
    return CWE_TO_OWASP.get(norm_cwe)
