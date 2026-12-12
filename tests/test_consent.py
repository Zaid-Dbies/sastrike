from __future__ import annotations

from sastrike.config import RedactionConfig
from sastrike.contracts.index import AnalysisSet, AnalysisSetEntry, Language, Stack, StackDetection
from sastrike.redaction.consent import (
    ConsentRecord,
    consent_digest,
    has_consent,
    make_consent_record,
    record_consent,
    render_banner,
)


def _aset() -> AnalysisSet:
    entries = [
        AnalysisSetEntry(
            path="app/Http/Controllers/UserController.php",
            size_bytes=500,
            language=Language.PHP,
            stack=Stack.PHP_LARAVEL,
            included=True,
            reason=None,
            est_tokens=143,
        ),
        AnalysisSetEntry(
            path="frontend/src/App.jsx",
            size_bytes=300,
            language=Language.JSX,
            stack=Stack.JS_REACT,
            included=True,
            reason=None,
            est_tokens=86,
        ),
        AnalysisSetEntry(
            path=".env",
            size_bytes=200,
            language=Language.ENV,
            stack=None,
            included=False,
            reason=None,
            est_tokens=57,
        ),
    ]
    return AnalysisSet(
        target_root="/tmp/sample-polyglot",
        stacks=[
            StackDetection(stack=Stack.PHP_LARAVEL, root=".", evidence=["composer.json"], version="^11.0"),
            StackDetection(stack=Stack.JS_REACT, root="frontend", evidence=["package.json"], version="^18.2.0"),
        ],
        entries=entries,
        included_files=2,
        included_bytes=800,
        included_tokens=229,
        excluded_files=1,
        excluded_by_reason={"secret-file": 1},
        rules_source="config/sastrike.yaml:analysis_set",
    )


# --------------------------------------------------------------- consent_digest
def test_consent_digest_deterministic():
    aset = _aset()
    d1 = consent_digest(aset, "openai")
    d2 = consent_digest(aset, "openai")
    assert d1 == d2
    assert len(d1) == 64  # sha256 hex


def test_consent_digest_changes_with_provider():
    aset = _aset()
    assert consent_digest(aset, "openai") != consent_digest(aset, "local")


def test_consent_digest_changes_with_included_set():
    aset = _aset()
    d1 = consent_digest(aset, "openai")
    aset.entries[0].included = False
    d2 = consent_digest(aset, "openai")
    assert d1 != d2


# --------------------------------------------------------------- consent file / has_consent / record_consent
def test_consent_file_path_expands_tilde(monkeypatch, tmp_path):
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    cfg = RedactionConfig(consent_file="~/.sastrike/consent.json")
    record = make_consent_record("openai", None, "abc123")
    record_consent(cfg, record)
    expected = fake_home / ".sastrike" / "consent.json"
    assert expected.is_file()


def test_has_consent_roundtrip(tmp_path):
    cfg = RedactionConfig(consent_file=str(tmp_path / "consent.json"))
    aset = _aset()
    digest = consent_digest(aset, "openai")

    assert has_consent(cfg, digest) is False

    record = make_consent_record("openai", "https://api.openai.com/v1", digest)
    record_consent(cfg, record)

    assert has_consent(cfg, digest) is True


def test_has_consent_false_for_missing_file(tmp_path):
    cfg = RedactionConfig(consent_file=str(tmp_path / "does-not-exist.json"))
    assert has_consent(cfg, "somedigest") is False


def test_changed_include_set_requires_new_consent(tmp_path):
    cfg = RedactionConfig(consent_file=str(tmp_path / "consent.json"))
    aset = _aset()
    digest1 = consent_digest(aset, "openai")
    record_consent(cfg, make_consent_record("openai", None, digest1))
    assert has_consent(cfg, digest1) is True

    aset.entries[0].included = False
    digest2 = consent_digest(aset, "openai")
    assert digest2 != digest1
    assert has_consent(cfg, digest2) is False


def test_record_consent_appends(tmp_path):
    cfg = RedactionConfig(consent_file=str(tmp_path / "consent.json"))
    record_consent(cfg, make_consent_record("openai", None, "digest-a"))
    record_consent(cfg, make_consent_record("local", "http://localhost:11434/v1", "digest-b"))
    assert has_consent(cfg, "digest-a") is True
    assert has_consent(cfg, "digest-b") is True


def test_consent_record_roundtrip_fields(tmp_path):
    cfg = RedactionConfig(consent_file=str(tmp_path / "consent.json"))
    record = ConsentRecord(
        accepted_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
        provider="openai",
        base_url=None,
        analysis_set_digest="digest-x",
        version="1",
    )
    record_consent(cfg, record)
    assert has_consent(cfg, "digest-x") is True


# --------------------------------------------------------------- render_banner
def test_render_banner_contains_required_facts():
    aset = _aset()
    banner = render_banner(aset, "openai", "https://api.openai.com/v1", ["gpt-5", "gpt-5-mini"])

    assert "openai" in banner
    assert "api.openai.com" in banner
    assert "gpt-5" in banner
    assert "gpt-5-mini" in banner
    assert str(aset.included_files) in banner
    assert str(aset.included_bytes) in banner
    assert "php-laravel" in banner
    assert "js-react" in banner
    assert "app" in banner  # top-level dir included
    assert "frontend" in banner  # top-level dir included

    lowered = banner.lower()
    assert "never" in lowered and "secret" in lowered
    assert "findings" in lowered and "never" in lowered and "internet" in lowered
    assert "--yes" in banner


def test_render_banner_default_openai_host_when_no_base_url():
    aset = _aset()
    banner = render_banner(aset, "openai", None, ["gpt-5"])
    assert "api.openai.com" in banner


def test_render_banner_custom_host():
    aset = _aset()
    banner = render_banner(aset, "local", "http://localhost:11434/v1", ["llama3"])
    assert "localhost" in banner
    assert "llama3" in banner
