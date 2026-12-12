"""Opengrep names a rule after the folder its file sits in. With rules under the home folder that put the
user's account name into every finding title, report and SARIF file."""

from __future__ import annotations

from pathlib import Path

from sastrike.engine.opengrep.adapter import public_rule_id, readable_title

HOME_RULES = Path("/Users/someone/.sastrike/rules/opengrep-rules")
REPO_RULES = Path("/Users/someone/Desktop/sastrike/rules/sastrike")
LONG = "Users.someone..sastrike.rules.opengrep-rules.javascript.lang.security.html-in-template-string"


def test_path_prefix_is_removed_and_the_ruleset_name_kept() -> None:
    assert public_rule_id(LONG, [HOME_RULES, REPO_RULES]) == "opengrep-rules.javascript.lang.security.html-in-template-string"
    custom = "Users.someone.Desktop.sastrike.rules.sastrike.php.laravel-xss"
    assert public_rule_id(custom, [HOME_RULES, REPO_RULES]) == "sastrike.php.laravel-xss"


def test_an_id_without_a_path_prefix_is_left_alone() -> None:
    assert public_rule_id("php.lang.security.injection.tainted-sql", [HOME_RULES]) == "php.lang.security.injection.tainted-sql"
    assert public_rule_id("", [HOME_RULES]) == ""


def test_a_home_folder_prefix_is_removed_even_for_an_unknown_rules_folder() -> None:
    assert "someone" not in public_rule_id("Users.someone.elsewhere.myrules.python.bad-thing", [HOME_RULES])
    assert "someone" not in public_rule_id("home.someone.rules.python.bad-thing", [])


def test_generic_engine_title_becomes_the_rule_name_in_words() -> None:
    short = "opengrep-rules.javascript.lang.security.html-in-template-string"
    assert readable_title(f"Opengrep Finding: {LONG}", short) == "Html in template string"
    assert readable_title(f"Semgrep Finding: {LONG}", short) == "Html in template string"


def test_a_real_title_is_kept() -> None:
    assert readable_title("SQL injection through raw query", "x.y.z") == "SQL injection through raw query"
