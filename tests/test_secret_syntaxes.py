"""The redactor must catch the common credential syntaxes real apps use
(PHP arrays, JSON, Django dicts, unquoted YAML, .env-style KEY=value) — not only `password = "..."`."""

from __future__ import annotations

import pytest

from sastrike.config import RedactionConfig
from sastrike.redaction.redactor import Redactor

SECRET_LINES = [
    ("'password' => 'S3cret!'", "S3cret!"),
    ('"password": "S3cret!"', "S3cret!"),
    ("'PASSWORD': 'S3cret!'", "S3cret!"),
    ("password: S3cret!", "S3cret!"),
    ("SECRET_KEY=abc123def456", "abc123def456"),
    ("DB_PASSWORD=S3cret!", "S3cret!"),
    ("API_TOKEN=tok_live_abcdef", "tok_live_abcdef"),
    # the same shapes as they appear in real files
    ("        'password' => 'CANARY_PHP_1',", "CANARY_PHP_1"),
    ('  {"db": {"password": "CANARY_JSON_1"}}', "CANARY_JSON_1"),
    ("      POSTGRES_PASSWORD: CANARY_YAML_1", "CANARY_YAML_1"),
    ('SECRET_KEY = "django-insecure-a1b2c3"', "django-insecure-a1b2c3"),
    ('$config["api_key"] = "k3y-Value-99";', "k3y-Value-99"),
    ("client_secret: 'Zx9-client-secret'", "Zx9-client-secret"),
    # JSON-escaped (a tool result is a JSON string): the egress guard must still see it
    ('{"text": "\'password\' => \\"S3cret!\\""}', "S3cret!"),
    ('{"text": "\\"password\\": \\"S3cret!\\""}', "S3cret!"),
    # Sastrike's own numbered file view / grep output (what the egress guard re-checks)
    ("12| DB_PASSWORD=S3cret!", "S3cret!"),
    ("docker-compose.yml:6:       password: CANARY_YAML_1", "CANARY_YAML_1"),
    # letters-only real passwords: only a closed list of cast/type words is skipped
    ("DB_PASSWORD=supersecret", "supersecret"),
    ("POSTGRES_PASSWORD: postgres", "postgres"),
    ("'password' => 'letmein'", "letmein"),
    ("ENV DB_PASSWORD=hunter", "hunter"),
    ("      - MYSQL_ROOT_PASSWORD=rootpassword", "rootpassword"),
    ("export API_TOKEN=abcdefghij", "abcdefghij"),
    # env()/getenv() lookups with a hardcoded fallback: the default IS the secret
    ("'password' => env('DB_PASSWORD', 'App-Prod-2024!'),", "App-Prod-2024!"),
    ("'key' => env('APP_KEY', 'base64:Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZg=='),",
     "base64:Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZg=="),
    ("SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY', 'django-insecure-q8x!z2k9')", "django-insecure-q8x!z2k9"),
    ('API_TOKEN = os.getenv("API_TOKEN", "tok-fallback-77")', "tok-fallback-77"),
    ("const pw = process.env.DB_PASSWORD || 'fallbackPw123';", "fallbackPw123"),
    ('const k = process.env.STRIPE_SECRET ?? "sk_fallback_999";', "sk_fallback_999"),
    ("$pw = $_ENV['DB_PASSWORD'] ?? 'envFallback42';", "envFallback42"),
    # JSON-escaped (egress guard over a tool result)
    ('{"text": "env(\\"DB_PASSWORD\\", \\"App-Prod-2024!\\")"}', "App-Prod-2024!"),
]


@pytest.mark.parametrize(("line", "secret"), SECRET_LINES)
def test_secret_syntax_is_redacted(line: str, secret: str) -> None:
    result = Redactor(RedactionConfig()).redact_text(line)
    assert secret not in result.redacted_text, result.redacted_text
    assert "<REDACTED:" in result.redacted_text
    assert len(result.redactions) >= 1


@pytest.mark.parametrize(
    "line",
    [
        'password = "changeme"',
        # env lookups, validation rules, casts, types and plain prose are not secrets
        "'password' => env('DB_PASSWORD'),",
        "'password' => 'required|string|min:8|confirmed',",
        "'password' => 'hashed',",
        "'password' => 'required',",
        "        'email_verified_at' => 'datetime', 'password' => 'hashed',",
        "    password: str = Field(...)",
        "    api_token: Optional",
        "'password' => 'The provided password is incorrect.',",
        "    password: Optional[str] = None",
        "    password: SecretStr",
        "  token: string;",
        "SECRET_KEY = os.environ['SECRET_KEY']",
        "SECRET_KEY = settings.SECRET_KEY",
        "API_KEY=${API_KEY}",
        "DB_PASSWORD=",
        "password: '{{ vault.db_password }}'",
        # env() defaults that are not secrets: a non-credential name, or an empty / placeholder fallback
        "'env' => env('APP_ENV', 'production'),",
        "'password' => env('DB_PASSWORD', ''),",
        "'password' => env('DB_PASSWORD', null),",
        "'password' => env('DB_PASSWORD', 'changeme'),",
        "'secret' => env('JWT_SECRET', 'example'),",
        "const pw = process.env.DB_PASSWORD || '';",
        "const host = process.env.DB_HOST || 'localhost-db';",
    ],
)
def test_non_secret_is_not_redacted(line: str) -> None:
    result = Redactor(RedactionConfig()).redact_text(line)
    assert result.redactions == []
    assert result.redacted_text == line


def test_redact_text_without_path_does_not_touch_the_line_cache() -> None:
    r = Redactor(RedactionConfig())
    r.redact_text("password: S3cret!")
    assert r._line_cache == {}


def test_redact_text_is_idempotent_on_its_own_output() -> None:
    r = Redactor(RedactionConfig())
    once = r.redact_text("'password' => 'S3cret!', 'token' => 'tok_live_9abc'").redacted_text
    twice = r.redact_text(once)
    assert twice.redacted_text == once
    assert twice.redactions == []


def test_a_quoted_key_after_prose_is_still_redacted() -> None:
    # Bandit's issue_text: "Possible hardcoded password: <the line>" — the prose `password: 'password'`
    # must not swallow the real key/value pair that follows it.
    line = "Possible hardcoded password: 'password' => 'CANARY_PHP_1',"
    result = Redactor(RedactionConfig()).redact_text(line)
    assert "CANARY_PHP_1" not in result.redacted_text
