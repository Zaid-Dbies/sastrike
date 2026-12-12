from __future__ import annotations

import os
from pathlib import Path

import pytest
from fake_secrets import GH_TOKEN, PEM_BEGIN_RSA, PEM_END_RSA, STRIPE_STYLE_KEY

from sastrike.config import RedactionConfig
from sastrike.contracts import Engine, Severity
from sastrike.redaction.redactor import Redactor

FIXTURE = Path(__file__).parent / "fixtures" / "sample-polyglot"


@pytest.fixture
def cfg():
    return RedactionConfig()


@pytest.fixture
def redactor(cfg):
    return Redactor(cfg)


def _all_text_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for filename in filenames:
            p = Path(dirpath) / filename
            if p.is_symlink():
                continue
            try:
                p.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            yield p


# --------------------------------------------------------------- line-preserving invariant
@pytest.mark.parametrize(
    "rel_path",
    [
        "app/Http/Controllers/UserController.php",
        "resources/views/profile.blade.php",
        ".env",
        "config/services.php",
        "scripts/tool.py",
        "keys/server.pem",
        "routes/web.php",
    ],
)
def test_redaction_is_line_preserving_for_fixtures(redactor, rel_path):
    original = (FIXTURE / rel_path).read_text(encoding="utf-8")
    result = redactor.redact_file(FIXTURE, rel_path)
    assert len(result.redacted_text.splitlines()) == len(original.splitlines())


def test_redaction_is_line_preserving_for_every_text_file_in_fixture(cfg):
    for p in _all_text_files(FIXTURE):
        rel = p.relative_to(FIXTURE).as_posix()
        r = Redactor(cfg)  # fresh instance per file to avoid cross-file interference on huge file
        original = p.read_text(encoding="utf-8")
        result = r.redact_text(original, path=rel)
        assert len(result.redacted_text.splitlines()) == len(original.splitlines()), rel


def test_multiline_pem_block_is_line_preserving(redactor):
    pem = (
        "before\n"
        f"{PEM_BEGIN_RSA}\n"
        "MIIFAKEfakefakefakefakefakefakefakefakefakefakefakefakefakefake\n"
        "FAKEfakefakefakefakefakefakefakefakefakefakefakefakefakefakefak\n"
        f"{PEM_END_RSA}\n"
        "after\n"
    )
    result = redactor.redact_text(pem, path="keys/inline.pem")
    assert len(result.redacted_text.splitlines()) == len(pem.splitlines())
    assert "MIIFAKE" not in result.redacted_text
    assert "-----BEGIN" not in result.redacted_text
    assert any(r.kind == "private_key_block" for r in result.redactions)
    assert "before" in result.redacted_text
    assert "after" in result.redacted_text


def test_pem_fixture_file_fully_redacted(redactor):
    result = redactor.redact_file(FIXTURE, "keys/server.pem")
    assert "MIIFAKE" not in result.redacted_text
    assert "-----BEGIN" not in result.redacted_text
    assert len(result.redactions) == 1
    assert result.redactions[0].kind == "private_key_block"


# --------------------------------------------------------------- safe lookups are never redacted
@pytest.mark.parametrize(
    "line",
    [
        "'password' => env('DB_PASSWORD'),",
        "value = os.environ['DB_PASSWORD']",
        "const value = process.env.DB_PASSWORD;",
        "value = getenv('DB_PASSWORD')",
        "'secret' => config('services.stripe.secret'),",
    ],
)
def test_env_lookups_are_never_redacted(redactor, line):
    result = redactor.redact_text(line, path="fake.php")
    assert result.redacted_text == line
    assert result.redactions == []


# --------------------------------------------------------------- SQL concatenation stays visible
def test_sql_concatenation_around_redacted_token_stays_visible(redactor):
    result = redactor.redact_file(FIXTURE, "app/Http/Controllers/UserController.php")
    matching = [line for line in result.redacted_text.splitlines() if "DB::select" in line and "api_token" in line]
    assert len(matching) == 1
    line = matching[0]
    assert GH_TOKEN not in line
    assert "<REDACTED:github_token:" in line
    # concatenation structure is preserved around the placeholder
    assert '" . "' in line or ". \"" in line
    assert "DB::select" in line
    assert "WHERE id = " in line


# --------------------------------------------------------------- same secret -> same placeholder
def test_same_secret_in_two_files_gets_same_placeholder(cfg):
    r = Redactor(cfg)
    secret_line = 'password = "hunter2hunter2"'
    result1 = r.redact_text(secret_line, path="a/one.py")
    result2 = r.redact_text(secret_line, path="b/two.py")
    assert result1.redactions[0].placeholder == result2.redactions[0].placeholder
    assert result1.redactions[0].digest == result2.redactions[0].digest


def test_hardcoded_password_fixture_is_redacted(redactor):
    result = redactor.redact_file(FIXTURE, "scripts/tool.py")
    assert "hunter2hunter2" not in result.redacted_text
    assert any(r.kind == "generic_password" for r in result.redactions)


def test_stripe_key_fixture_is_redacted_as_stripe_kind(redactor):
    result = redactor.redact_file(FIXTURE, "config/services.php")
    assert STRIPE_STYLE_KEY not in result.redacted_text
    kinds = {r.kind for r in result.redactions}
    assert "stripe_key" in kinds


def test_laravel_app_key_redacted_from_env(redactor):
    result = redactor.scan_secret_file(FIXTURE, ".env")
    kinds = {r.kind for r in result}
    assert "laravel_app_key" in kinds


# --------------------------------------------------------------- placeholder values never redacted
@pytest.mark.parametrize(
    "line",
    [
        'password = "changeme"',
        'token = "xxx"',
        'secret = "your-api-key-here"',
        'api_key = "<your-key>"',
    ],
)
def test_placeholder_like_values_are_not_redacted(redactor, line):
    result = redactor.redact_text(line, path="fake.py")
    assert result.redactions == []
    assert result.redacted_text == line


# --------------------------------------------------------------- scan_secret_file
def test_scan_secret_file_every_key_value_pair(redactor):
    redactions = redactor.scan_secret_file(FIXTURE, ".env")
    keys_covered = {r.line for r in redactions}
    # DB_PASSWORD, APP_KEY, and generic values (APP_NAME etc) all produce a redaction
    assert len(redactions) >= 6
    assert len(keys_covered) == len(redactions)  # one per non-empty KEY=VALUE line


def test_scan_secret_file_never_returns_text(redactor):
    result = redactor.scan_secret_file(FIXTURE, ".env")
    for r in result:
        assert not hasattr(r, "text")
        assert not hasattr(r, "redacted_text")


def test_db_password_env_value_classified_as_generic_password(redactor):
    redactions = redactor.scan_secret_file(FIXTURE, ".env")
    # sanity: no placeholder ever contains the raw key name or the raw secret value
    assert all("SupErFakePassw0rd123" not in r.placeholder for r in redactions)
    kinds_by_line = {r.line: r.kind for r in redactions}
    assert "generic_password" in kinds_by_line.values()


# --------------------------------------------------------------- to_findings
def test_to_findings_shape(redactor):
    result = redactor.redact_file(FIXTURE, "app/Http/Controllers/UserController.php")
    findings = redactor.to_findings(result.redactions, run_id="20260101-000000-abcdef", target_root=FIXTURE)
    assert len(findings) == len(result.redactions)
    for f in findings:
        assert f.engine == Engine.SECRETS
        assert f.cwe == "CWE-798"
        assert f.category == "secret"
        assert f.owasp_2021 == "A07:2021"
        assert f.severity == Severity.HIGH
        assert f.run_id == "20260101-000000-abcdef"
        # never leaks the real secret
        assert GH_TOKEN not in f.snippet
        assert "<REDACTED:" in f.snippet
        # location is relative posix, inside target
        assert not f.location.path.startswith("/")
        assert "\\" not in f.location.path
        assert not f.location.path.startswith("..")


def test_to_findings_snippet_is_redacted_line_not_secret(redactor):
    result = redactor.redact_file(FIXTURE, "scripts/tool.py")
    findings = redactor.to_findings(result.redactions, run_id="run1", target_root=FIXTURE)
    assert findings
    for f in findings:
        assert "hunter2hunter2" not in f.snippet
        assert "hunter2hunter2" not in f.description
        assert "hunter2hunter2" not in f.title


def test_well_known_placeholder_values_are_not_secrets():
    from sastrike.config import RedactionConfig
    from sastrike.redaction.redactor import Redactor

    r = Redactor(RedactionConfig())
    for line in [
        'case Password = "password";',
        "$x = ['password' => 'secret'];",
        'API_TOKEN = "your_token_here"',
        'password: "{{ vault.db_password }}"',
        "token = '${TOKEN}'",
    ]:
        assert r.redact_text(line, path="a.php").redactions == [], line
    hit = r.redact_text("$user->password = 'S0meRealDefault!';", path="a.php")
    assert len(hit.redactions) == 1
