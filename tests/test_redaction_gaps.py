"""Secret shapes and files the redactor used to miss.

Each group is one gap: a `KEY=value` pair written inside quotes (a docker-compose list item), a
Dockerfile `ARG`, private-key headers other than RSA / EC / OPENSSH, key files, and files whose
language Sastrike does not analyse (Dockerfile, Terraform, shell scripts).

Key-shaped text is assembled at run time, as in fake_secrets.py, so none sits in this file.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

import sastrike.orchestrator.loop as loop_mod
from sastrike.config import RedactionConfig, load_config
from sastrike.contracts import ScanMode, Severity
from sastrike.orchestrator.run import Run
from sastrike.redaction.redactor import Redactor
from sastrike.target.loader import load_target

_DASHES = "-" * 5
_KEY_BODY = "MIIFAKEfakefakefakefakefakefakefakefakefakefakefakefakefakefake"


def _key_block(label: str) -> str:
    """A made-up private-key block with the given header label, e.g. "DSA PRIVATE KEY"."""
    return f"{_DASHES}BEGIN {label}{_DASHES}\n{_KEY_BODY}\n{_KEY_BODY}\n{_DASHES}END {label}{_DASHES}"


# ------------------------------------------------------------------ KEY=value lines
KEY_VALUE_LINES = [
    # docker-compose `environment:` list items with the whole pair in quotes
    ('      - "MYSQL_PASSWORD=Qu0tedCanary1"', "Qu0tedCanary1"),
    ("      - 'MYSQL_ROOT_PASSWORD=Qu0tedCanary2'", "Qu0tedCanary2"),
    ('      - "API_TOKEN=Qu0tedCanary3"  # set by ops', "Qu0tedCanary3"),
    # the same line as Sastrike shows it to a model (numbered view, grep output)
    ('7|       - "MYSQL_PASSWORD=Qu0tedCanary4"', "Qu0tedCanary4"),
    ('docker-compose.yml:7:      - "MYSQL_PASSWORD=Qu0tedCanary5"', "Qu0tedCanary5"),
    # Dockerfile build arguments; instruction names are not case-sensitive
    ("ARG API_TOKEN=ArgCanary0001", "ArgCanary0001"),
    ('ARG DB_PASSWORD="ArgCanary0002"', "ArgCanary0002"),
    ("arg NPM_TOKEN=ArgCanary0003", "ArgCanary0003"),
    ("env DB_PASSWORD=EnvCanary0004", "EnvCanary0004"),
]


@pytest.mark.parametrize(("line", "secret"), KEY_VALUE_LINES)
def test_key_value_line_is_redacted(line: str, secret: str) -> None:
    result = Redactor(RedactionConfig()).redact_text(line)
    assert secret not in result.redacted_text, result.redacted_text
    assert len(result.redactions) == 1


@pytest.mark.parametrize(
    "line",
    [
        '      - "MYSQL_PASSWORD=${MYSQL_PASSWORD}"',  # a reference, not a value
        "ARG API_TOKEN",  # declared, no default
        "ARG NODE_VERSION=20.11.1-alpine",  # not a credential name
        '      - "APP_ENV=production"',
    ],
)
def test_key_value_line_without_a_secret_is_left_alone(line: str) -> None:
    result = Redactor(RedactionConfig()).redact_text(line)
    assert result.redactions == []
    assert result.redacted_text == line


# ------------------------------------------------------------------ private-key blocks
KEY_LABELS = [
    "DSA PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
    # already covered before; kept so a rewrite of the pattern cannot lose them
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PRIVATE KEY",
]


@pytest.mark.parametrize("label", KEY_LABELS)
def test_private_key_block_is_redacted(label: str) -> None:
    text = f"before\n{_key_block(label)}\nafter"
    result = Redactor(RedactionConfig()).redact_text(text, path="infra/key.tf")
    assert _KEY_BODY not in result.redacted_text
    assert "PRIVATE KEY" not in result.redacted_text
    assert [r.kind for r in result.redactions] == ["private_key_block"]
    assert len(result.redacted_text.split("\n")) == len(text.split("\n"))
    assert result.redacted_text.startswith("before\n") and result.redacted_text.endswith("\nafter")


def test_public_key_block_is_not_redacted() -> None:
    text = _key_block("PUBLIC KEY")
    result = Redactor(RedactionConfig()).redact_text(text)
    assert result.redactions == []
    assert result.redacted_text == text


# ------------------------------------------------------------------ key files
def test_key_file_is_reported(tmp_path: Path) -> None:
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "deploy.pem").write_text(_key_block("RSA PRIVATE KEY") + "\n", encoding="utf-8")
    redactor = Redactor(RedactionConfig())

    redactions = redactor.scan_secret_file(tmp_path, "keys/deploy.pem")

    assert [(r.kind, r.line, r.in_secret_file) for r in redactions] == [("private_key_block", 1, True)]
    findings = redactor.to_findings(redactions, run_id="20260101-000000-abcdef", target_root=tmp_path)
    assert len(findings) == 1
    assert findings[0].location.path == "keys/deploy.pem"
    assert findings[0].severity == Severity.LOW  # a key file is where a key belongs; see to_findings
    assert _KEY_BODY not in findings[0].model_dump_json()


def test_key_file_view_hides_the_key(tmp_path: Path) -> None:
    text = "# deploy key\n" + _key_block("OPENSSH PRIVATE KEY") + "\n"
    (tmp_path / "id_rsa").write_text(text, encoding="utf-8")

    view = Redactor(RedactionConfig()).redacted_view(tmp_path, "id_rsa", secret_file=True)

    assert _KEY_BODY not in view
    assert len(view.split("\n")) == len(text.split("\n"))
    assert view.startswith("# deploy key\n")


def test_key_lines_in_a_secret_file_are_not_read_as_settings(tmp_path: Path) -> None:
    # A base64 line can end in "==", which looks like NAME=value to the .env reader.
    block = f"{_DASHES}BEGIN PRIVATE KEY{_DASHES}\nMIIFAKEfakefakefakefake==\n{_DASHES}END PRIVATE KEY{_DASHES}"
    (tmp_path / "server.key").write_text(block + "\n", encoding="utf-8")

    redactions = Redactor(RedactionConfig()).scan_secret_file(tmp_path, "server.key")

    assert [r.kind for r in redactions] == ["private_key_block"]


# ------------------------------------------------------------------ files in a language Sastrike does not analyse
def _new_run(tmp_path: Path, target_root: Path) -> Run:
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.kb_dir = str(tmp_path / "kb")
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    target = load_target(target_root)
    return Run.create(target, cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=1.0, mode=ScanMode.FULL)


async def _secret_findings(tmp_path: Path, target_root: Path) -> dict[str, list[dict]]:
    """Run the analysis-set and redaction steps; return the secret findings by file path."""
    run = _new_run(tmp_path, target_root)
    aset = await loop_mod._step_analysis_set(run)
    await loop_mod._step_redaction(run, aset)
    by_path: dict[str, list[dict]] = {}
    findings_path = run.run_dir / "findings.jsonl"
    if findings_path.exists():
        for line in findings_path.read_text(encoding="utf-8").splitlines():
            finding = json.loads(line)
            by_path.setdefault(finding["location"]["path"], []).append(finding)
    return by_path


def _project(root: Path) -> Path:
    root.mkdir()
    (root / "app.py").write_text("print('hello')\n", encoding="utf-8")
    return root


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("rel_path", "content"),
    [
        ("Dockerfile", "FROM python:3.12\nARG API_TOKEN=FileCanary0001\n"),
        ("deploy.sh", "#!/bin/sh\nexport DB_PASSWORD=FileCanary0002\n"),
        ("conf/app.ini", "[db]\npassword: FileCanary0003\n"),
        ("infra/main.tf", 'resource "tls_private_key" "k" {}\n' + _key_block("RSA PRIVATE KEY") + "\n"),
        ("src/Main.java", 'class Main { String password = "FileCanary0005"; }\n'),
    ],
    ids=["dockerfile", "shell", "ini", "terraform", "java"],
)
async def test_file_in_an_unanalysed_language_is_secret_scanned(tmp_path: Path, rel_path: str, content: str) -> None:
    root = _project(tmp_path / "target")
    (root / rel_path).parent.mkdir(parents=True, exist_ok=True)
    (root / rel_path).write_text(content, encoding="utf-8")

    by_path = await _secret_findings(tmp_path, root)

    assert rel_path in by_path, sorted(by_path)
    assert "FileCanary" not in json.dumps(by_path[rel_path])
    assert _KEY_BODY not in json.dumps(by_path[rel_path])


@pytest.mark.asyncio
async def test_unanalysed_file_is_not_copied_into_the_redacted_view(tmp_path: Path) -> None:
    # Scanned for secrets only: it stays out of the set of files a model can be shown.
    root = _project(tmp_path / "target")
    (root / "deploy.sh").write_text("export DB_PASSWORD=FileCanary0006\n", encoding="utf-8")

    run = _new_run(tmp_path, root)
    aset = await loop_mod._step_analysis_set(run)
    await loop_mod._step_redaction(run, aset)

    assert not (run.run_dir / "redacted" / "deploy.sh").exists()
    assert (run.run_dir / "redacted" / "app.py").exists()


@pytest.mark.asyncio
async def test_binary_file_is_not_secret_scanned(tmp_path: Path) -> None:
    root = _project(tmp_path / "target")
    (root / "tests").mkdir()
    (root / "tests" / "blob.dat").write_bytes(b"\x00\x01\x02\nDB_PASSWORD=FileCanary0007\n")

    by_path = await _secret_findings(tmp_path, root)

    assert "tests/blob.dat" not in by_path


@pytest.mark.asyncio
@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
async def test_link_to_a_file_outside_the_project_is_not_read(tmp_path: Path) -> None:
    outside = tmp_path / "outside.sh"
    outside.write_text("export DB_PASSWORD=FileCanary0008\n", encoding="utf-8")
    root = _project(tmp_path / "target")
    (root / "linked.sh").symlink_to(outside)
    (root / "linked.py").symlink_to(outside)

    by_path = await _secret_findings(tmp_path, root)

    assert "linked.sh" not in by_path
    assert "linked.py" not in by_path


# ------------------------------------------------------------------ a secret on a very long line
def test_secret_on_a_very_long_line_becomes_a_finding(tmp_path: Path) -> None:
    # A minified bundle puts a whole file on one line. The finding keeps the start of that line.
    line = 'var a=1;' * 700 + 'var password = "LongLineCanary1";' + 'var b=2;' * 700
    (tmp_path / "bundle.js").write_text(line + "\n", encoding="utf-8")
    redactor = Redactor(RedactionConfig())

    result = redactor.redact_file(tmp_path, "bundle.js")
    findings = redactor.to_findings(result.redactions, run_id="20260101-000000-abcdef", target_root=tmp_path)

    assert len(findings) == 1
    assert len(findings[0].snippet) == 4000
    assert findings[0].snippet == result.redacted_text[:4000]


# ------------------------------------------------------------------ long lines must not stall the scan
@pytest.mark.parametrize(
    "line",
    [
        "deadbeef01" * 15_000,  # a hex blob on one line (an encrypted file, an embedded image)
        "a1b2c3d4e5" * 15_000,
        "1234567890" * 15_000,
        " " * 20_000,  # a padding file: nothing but spaces
        "DB_PASSWORD=abcdef12" + " " * 20_000 + "x",  # runs to the end of the KEY=value pattern, then fails
        "-" * 20_000,  # a ruler line
        "l-1.5-2.25c-1-2-3.5-4" * 2_000,  # a minified SVG path: no spaces at all
    ],
    ids=["hex", "letters-and-digits", "digits", "spaces", "spaces-after-a-value", "dashes", "svg-path"],
)
def test_long_line_without_a_secret_is_scanned_quickly(line: str) -> None:
    started = time.monotonic()
    result = Redactor(RedactionConfig()).redact_text(line)
    took = time.monotonic() - started

    assert result.redactions == []
    assert took < 3.0, f"{took:.1f}s for one line of {len(line)} characters"


@pytest.mark.parametrize(
    ("line", "secret"),
    [
        ("DATABASE_URL=postgres://app:UrlCanary001@db.internal:5432/app", "UrlCanary001"),
        ('url = "postgresql+psycopg2://app:UrlCanary002@db/app"', "UrlCanary002"),
        ("mongodb+srv://app:UrlCanary003@cluster0.example.net/app", "UrlCanary003"),
        ("x" * 5_000 + " redis://default:UrlCanary004@cache:6379/0", "UrlCanary004"),
    ],
)
def test_password_in_a_connection_url_is_redacted(line: str, secret: str) -> None:
    result = Redactor(RedactionConfig()).redact_text(line)
    assert secret not in result.redacted_text
    assert "db_url" in {r.kind for r in result.redactions}
