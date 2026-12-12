"""Fake, secret-shaped values for the tests.

Sastrike's job includes spotting secrets and keeping them away from the model, so the tests need
things that LOOK like keys. Every value here is made up and is assembled from harmless pieces at
run time, so no key-shaped text sits in any committed file (and no secret scanner flags this repo).

Sample files that must contain one of these values are stored as `<name>.tmpl` with an
`@@NAME@@` placeholder and are written out by `render_fixture_templates()` when the tests start
(see conftest.py). The written files are git-ignored.
"""

from __future__ import annotations

from pathlib import Path

GH_TOKEN = "ghp_" + "1234567890abcdef" * 2 + "1234"
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
AWS_KEY_DOCS_EXAMPLE = "AKIA" + "IOSFODNN7EXAMPLE"
OPENAI_STYLE_KEY = "sk-" + "realsecretvaluehere1234567890"
STRIPE_STYLE_KEY = "sk_live_" + "FAKEfakeFAKEfakeFAKEfake12"
_KEY = "PRIVATE " + "KEY-----"
PEM_BEGIN_RSA = "-----BEGIN RSA " + _KEY
PEM_END_RSA = "-----END RSA " + _KEY
PEM_BEGIN = "-----BEGIN " + _KEY
PEM_END = "-----END " + _KEY
LARAVEL_APP_KEY = "base64:" + "ZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2U9"
DB_PASSWORD = "SupErFake" + "Passw0rd123!"

PLACEHOLDERS = {
    "GH_TOKEN": GH_TOKEN,
    "STRIPE_STYLE_KEY": STRIPE_STYLE_KEY,
    "PEM_BEGIN_RSA": PEM_BEGIN_RSA,
    "PEM_END_RSA": PEM_END_RSA,
    "PEM_BEGIN": PEM_BEGIN,
    "PEM_END": PEM_END,
    "LARAVEL_APP_KEY": LARAVEL_APP_KEY,
    "DB_PASSWORD": DB_PASSWORD,
}

FIXTURES = Path(__file__).parent / "fixtures"


def render_fixture_templates(root: Path = FIXTURES) -> list[Path]:
    """Write `<name>` next to every `<name>.tmpl` under `root`, placeholders filled in. Idempotent."""
    written = []
    for tmpl in sorted(root.rglob("*.tmpl")):
        text = tmpl.read_text(encoding="utf-8")
        for name, value in PLACEHOLDERS.items():
            text = text.replace(f"@@{name}@@", value)
        out = tmpl.with_name(tmpl.name[: -len(".tmpl")])
        if not out.exists() or out.read_text(encoding="utf-8") != text:
            out.write_text(text, encoding="utf-8")
            written.append(out)
    return written
