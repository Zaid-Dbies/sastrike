from __future__ import annotations

from sastrike.engine.categories import category_for, normalize_cwe, owasp_for


def test_normalize_cwe_variants():
    assert normalize_cwe("CWE-89") == "CWE-89"
    assert normalize_cwe("89") == "CWE-89"
    assert normalize_cwe("cwe:89") == "CWE-89"
    assert normalize_cwe("CWE-89: SQL Injection") == "CWE-89"
    assert normalize_cwe(89) == "CWE-89"
    assert normalize_cwe(None) is None
    assert normalize_cwe("not-a-cwe") is None


def test_category_for_cwe_first():
    assert category_for("some.rule.id", [], "CWE-89") == "sqli"
    assert category_for("some.rule.id", [], "CWE-79: Cross-site Scripting") == "xss"
    assert category_for("some.rule.id", [], "CWE-918") == "ssrf"
    assert category_for("some.rule.id", [], "CWE-798") == "secret"


def test_category_for_keyword_fallback():
    assert category_for("php.laravel.security.sqli.where-raw-tainted", []) == "sqli"
    assert category_for("javascript.react.security.audit.react-dangerouslysetinnerhtml", []) == "xss"
    assert category_for("generic.secrets.security.detected-hardcoded-password", []) == "secret"
    assert category_for("nonsense.rule.id.without.hints", []) == "other"


def test_category_for_tags():
    assert category_for("some.rule", ["command-injection", "security"]) == "command-injection"


def test_owasp_for_common_cwes():
    assert owasp_for("CWE-89") == "A03:2021"
    assert owasp_for("CWE-79") == "A03:2021"
    assert owasp_for("CWE-798") == "A02:2021"
    assert owasp_for("CWE-918") == "A10:2021"
    assert owasp_for("CWE-639") == "A01:2021"
    assert owasp_for(None) is None
    assert owasp_for("CWE-999999") is None
