"""Local-only fine-tuning export (`sastrike kb export --format openai-jsonl`).

Covers: two projects (one listed as a private project in kb.no_share_suggest) with verdicts
and a target file containing a fake secret -- default export excludes the private one, `--project
<name>` includes it, the secret is redacted in the output, a verdict whose file is missing (or whose
project predates the export feature and has no recorded target root) is exported with "(code unavailable)",
the output file is 0600, and every line parses as JSON with exactly the three chat roles."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from fake_secrets import AWS_KEY_DOCS_EXAMPLE
from typer.testing import CliRunner

import sastrike.cli as cli_module
from sastrike.cli import app
from sastrike.config import KBConfig, RedactionConfig
from sastrike.kb.export import export_openai_jsonl
from sastrike.kb.store import ProjectKB, Verdict, project_kb_path

runner = CliRunner()

PRIVATE_NAME = "example-private-app"  # the project this file lists in kb.no_share_suggest

# AWS's own published example access key id (never a real credential) -- matches the redactor's
# `aws_access_key` pattern (`AKIA[0-9A-Z]{16}`), same as tests/test_redactor.py.
FAKE_SECRET = AWS_KEY_DOCS_EXAMPLE


def _fake_cfg(kb_root: Path, *, no_share: list[str] | None = None) -> SimpleNamespace:
    return SimpleNamespace(
        kb_path=lambda: kb_root,
        kb=KBConfig(no_share_suggest=no_share if no_share is not None else [PRIVATE_NAME]),
        redaction=RedactionConfig(),
    )


def _verdict(**overrides) -> Verdict:
    base = {
        "fingerprint": "fp1", "rule_id": "r1", "category": "sqli", "engine": "opengrep", "path": "app.py",
        "start_line": 10, "symbol": None, "stack": "python-flask", "decision": "real", "note": "",
        "code_hash": None, "run_id": "run1", "decided_at": datetime(2026, 1, 1, tzinfo=UTC),
    }
    base.update(overrides)
    return Verdict(**base)


def _source_with_secret(secret_line: int, secret: str, total_lines: int = 25) -> str:
    lines = [f"line {i}" for i in range(1, total_lines + 1)]
    lines[secret_line - 1] = f'AWS_KEY = "{secret}"  # line {secret_line}'
    return "\n".join(lines) + "\n"


def _make_lab_project(kb_root: Path, tmp_path: Path) -> Path:
    """A normal project: recorded target_root (as `open_project_kb` would set it), two verdicts --
    one whose file exists and holds the fake secret, one whose file is missing."""
    src_root = tmp_path / "lab-src"
    src_root.mkdir()
    (src_root / "app.py").write_text(_source_with_secret(10, FAKE_SECRET), encoding="utf-8")

    path = project_kb_path(kb_root, "lab", src_root)
    kb = ProjectKB.open(path)
    kb.set_meta("target_root", str(src_root))
    kb.set_meta("target_name", "lab")
    kb.record(_verdict(fingerprint="fp-secret", path="app.py", start_line=10, decision="real"))
    kb.record(
        _verdict(
            fingerprint="fp-missing", path="does_not_exist.py", start_line=3,
            decision="not_a_bug", note="dead code",
        )
    )
    kb.close()
    return path


def _make_private_project(kb_root: Path, tmp_path: Path) -> Path:
    src_root = tmp_path / "private-src"
    src_root.mkdir()
    (src_root / "billing.py").write_text(_source_with_secret(1, FAKE_SECRET, total_lines=5), encoding="utf-8")

    path = project_kb_path(kb_root, PRIVATE_NAME, src_root)
    kb = ProjectKB.open(path)
    kb.set_meta("target_root", str(src_root))
    kb.set_meta("target_name", PRIVATE_NAME)
    kb.record(_verdict(fingerprint="fp-private", path="billing.py", start_line=1, decision="real"))
    kb.close()
    return path


def _make_legacy_project_without_meta(kb_root: Path, tmp_path: Path) -> Path:
    """A project store created before the export feature: `ProjectKB.open(path)` directly, no `set_meta`
    call ever made (mirrors how every older project kb looks) -- target root is unknown."""
    src_root = tmp_path / "legacy-src"
    src_root.mkdir()
    (src_root / "old.py").write_text(_source_with_secret(1, FAKE_SECRET, total_lines=5), encoding="utf-8")

    path = project_kb_path(kb_root, "legacy", src_root)
    kb = ProjectKB.open(path)
    kb.record(_verdict(fingerprint="fp-legacy", path="old.py", start_line=1, decision="not_a_bug"))
    kb.close()
    return path


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# --------------------------------------------------------------------------- export_openai_jsonl


def test_default_export_excludes_private_project(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    _make_private_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)

    result = export_openai_jsonl(cfg, tmp_path / "out.jsonl")

    assert PRIVATE_NAME not in result.projects
    assert "lab" in result.projects
    assert result.written == 2  # only the lab project's two verdicts

    records = _read_jsonl(tmp_path / "out.jsonl")
    assert all("billing.py" not in r["messages"][1]["content"] for r in records)


def test_named_project_includes_the_private_project(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    _make_private_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)

    result = export_openai_jsonl(cfg, tmp_path / "out.jsonl", projects=[PRIVATE_NAME])

    assert result.projects == [PRIVATE_NAME]
    assert result.written == 1
    records = _read_jsonl(tmp_path / "out.jsonl")
    assert "billing.py" in records[0]["messages"][1]["content"]


def test_secret_is_redacted_not_leaked(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)

    export_openai_jsonl(cfg, tmp_path / "out.jsonl")

    raw = (tmp_path / "out.jsonl").read_text(encoding="utf-8")
    assert FAKE_SECRET not in raw
    assert "<REDACTED:aws_access_key:" in raw


def test_missing_file_exports_code_unavailable_and_counts_skipped(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)

    result = export_openai_jsonl(cfg, tmp_path / "out.jsonl")

    assert result.skipped_no_snippet == 1
    records = _read_jsonl(tmp_path / "out.jsonl")
    missing = [r for r in records if "does_not_exist.py" in r["messages"][1]["content"]]
    assert len(missing) == 1
    assert "(code unavailable)" in missing[0]["messages"][1]["content"]


def test_legacy_project_without_meta_exports_code_unavailable(tmp_path: Path) -> None:
    """An older project kb (no `target_root` in `meta`) is still exported -- with
    "(code unavailable)" rather than being dropped or erroring."""
    kb_root = tmp_path / "kb"
    _make_legacy_project_without_meta(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)

    result = export_openai_jsonl(cfg, tmp_path / "out.jsonl")

    assert result.written == 1
    assert result.skipped_no_snippet == 1
    records = _read_jsonl(tmp_path / "out.jsonl")
    assert "(code unavailable)" in records[0]["messages"][1]["content"]
    assert FAKE_SECRET not in records[0]["messages"][1]["content"]


def test_output_file_is_mode_0600(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)
    out_path = tmp_path / "out.jsonl"

    export_openai_jsonl(cfg, out_path)

    mode = stat.S_IMODE(out_path.stat().st_mode)
    assert mode == 0o600


def test_every_line_is_json_with_exactly_three_roles(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    _make_private_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)

    export_openai_jsonl(cfg, tmp_path / "out.jsonl", projects=["lab", PRIVATE_NAME])

    records = _read_jsonl(tmp_path / "out.jsonl")
    assert records  # non-empty
    for r in records:
        roles = [m["role"] for m in r["messages"]]
        assert roles == ["system", "user", "assistant"]
        assert r["messages"][0]["content"]
        assert r["messages"][1]["content"]
        assert r["messages"][2]["content"] in ("real",) or r["messages"][2]["content"].startswith("not a bug")


def test_not_a_bug_assistant_content_includes_note(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)

    export_openai_jsonl(cfg, tmp_path / "out.jsonl")

    records = _read_jsonl(tmp_path / "out.jsonl")
    not_a_bug = next(r for r in records if "does_not_exist.py" in r["messages"][1]["content"])
    assert not_a_bug["messages"][2]["content"] == "not a bug — dead code"


def test_note_secret_is_redacted_in_assistant_content(tmp_path: Path) -> None:
    """A verdict's note is user free text and can contain a pasted secret -- it must be redacted the
    same as a code snippet before it lands in the "assistant" turn."""
    kb_root = tmp_path / "kb"
    src_root = tmp_path / "note-src"
    src_root.mkdir()
    (src_root / "app.py").write_text(_source_with_secret(10, "unrelated", total_lines=25), encoding="utf-8")

    path = project_kb_path(kb_root, "noteproj", src_root)
    kb = ProjectKB.open(path)
    kb.set_meta("target_root", str(src_root))
    kb.record(
        _verdict(
            fingerprint="fp-note", path="app.py", start_line=10, decision="not_a_bug",
            note=f"turns out this matches a real key: {FAKE_SECRET}",
        )
    )
    kb.close()
    cfg = _fake_cfg(kb_root)

    export_openai_jsonl(cfg, tmp_path / "out.jsonl")

    raw = (tmp_path / "out.jsonl").read_text(encoding="utf-8")
    assert FAKE_SECRET not in raw
    records = _read_jsonl(tmp_path / "out.jsonl")
    assistant_content = records[0]["messages"][2]["content"]
    assert assistant_content.startswith("not a bug — ")
    assert "<REDACTED:aws_access_key:" in assistant_content


def test_export_openai_jsonl_unknown_project_raises_library_error_not_typer_exit(tmp_path: Path) -> None:
    """`export_openai_jsonl` is a library function: an unresolvable --project name must raise a plain
    LookupError, never `sastrike.cli`'s console.print + typer.Exit."""
    import typer

    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)

    with pytest.raises(LookupError):
        export_openai_jsonl(cfg, tmp_path / "out.jsonl", projects=["no-such-project"])

    # Also, definitely not the CLI's typer.Exit.
    try:
        export_openai_jsonl(cfg, tmp_path / "out.jsonl", projects=["no-such-project"])
    except typer.Exit:
        pytest.fail("export_openai_jsonl must not raise typer.Exit -- it is a library function")
    except LookupError:
        pass


def test_export_refuses_to_write_through_a_symlink(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)

    real_target = tmp_path / "real_secret_place.jsonl"
    real_target.write_text("untouched\n", encoding="utf-8")
    out_link = tmp_path / "out.jsonl"
    out_link.symlink_to(real_target)

    with pytest.raises((ValueError, OSError)):
        export_openai_jsonl(cfg, out_link)

    assert real_target.read_text(encoding="utf-8") == "untouched\n"  # never written through the link


def test_written_and_skipped_are_independent_across_projects(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)  # 1 with snippet, 1 without
    _make_legacy_project_without_meta(kb_root, tmp_path)  # 1 without (no meta at all)
    cfg = _fake_cfg(kb_root)

    result = export_openai_jsonl(cfg, tmp_path / "out.jsonl")

    assert result.written == 3
    assert result.skipped_no_snippet == 2


# --------------------------------------------------------------------------- CLI


def _patch_kb_dir(monkeypatch, kb_dir: Path) -> None:
    orig_load_config = cli_module.load_config

    def _patched_load_config():
        cfg, models_cfg, settings = orig_load_config()
        cfg.kb_dir = str(kb_dir)
        return cfg, models_cfg, settings

    monkeypatch.setattr(cli_module, "load_config", _patched_load_config)


def test_cli_export_prints_local_only_disclaimer(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SASTRIKE_CONFIG_DIR", str(Path(__file__).resolve().parents[1] / "config"))
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    _patch_kb_dir(monkeypatch, kb_root)

    out_path = tmp_path / "ft.jsonl"
    result = runner.invoke(app, ["kb", "export", "--format", "openai-jsonl", "--out", str(out_path)])

    assert result.exit_code == 0, result.output
    assert "Local file only. Nothing was uploaded." in result.output
    assert out_path.exists()
    assert stat.S_IMODE(out_path.stat().st_mode) == 0o600


def test_cli_export_unknown_project_prints_error_and_exits_1(tmp_path: Path, monkeypatch) -> None:
    """The CLI wrapper (`sastrike.cli._resolve_kb_project`) still prints a clear error and exits 1 for
    an unresolvable --project -- exactly as before the resolver was split into sastrike.kb.projects."""
    monkeypatch.setenv("SASTRIKE_CONFIG_DIR", str(Path(__file__).resolve().parents[1] / "config"))
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    _patch_kb_dir(monkeypatch, kb_root)

    result = runner.invoke(
        app,
        ["kb", "export", "--format", "openai-jsonl", "--out", str(tmp_path / "out.jsonl"),
         "--project", "no-such-project"],
    )
    assert result.exit_code == 1
    assert "no project kb matches" in result.output
    assert not (tmp_path / "out.jsonl").exists()


def test_cli_export_rejects_unsupported_format(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SASTRIKE_CONFIG_DIR", str(Path(__file__).resolve().parents[1] / "config"))
    kb_root = tmp_path / "kb"
    _patch_kb_dir(monkeypatch, kb_root)

    result = runner.invoke(
        app, ["kb", "export", "--format", "csv", "--out", str(tmp_path / "out.csv")]
    )
    assert result.exit_code != 0
    assert not (tmp_path / "out.csv").exists()


# --------------------------------------------------------------------------- meta table (store.py)


def test_project_kb_set_get_meta_roundtrip(tmp_path: Path) -> None:
    kb = ProjectKB.open(tmp_path / "p.sqlite")
    assert kb.get_meta("target_root") is None
    kb.set_meta("target_root", "/x/y")
    assert kb.get_meta("target_root") == "/x/y"
    kb.set_meta("target_root", "/x/z")  # overwrite
    assert kb.get_meta("target_root") == "/x/z"
    kb.close()


def test_open_project_kb_records_target_root_and_name(tmp_path: Path) -> None:
    from sastrike.kb.store import open_project_kb

    target_root = tmp_path / "target"
    target_root.mkdir()
    run = SimpleNamespace(
        cfg=SimpleNamespace(kb_path=lambda: tmp_path / "kb"),
        target=SimpleNamespace(name="lab", root=target_root),
    )
    kb = open_project_kb(run)
    try:
        assert kb.get_meta("target_root") == str(target_root)
        assert kb.get_meta("target_name") == "lab"
    finally:
        kb.close()


# --------------------------------------------------------------------------- secret files, overwrite safety, connection cleanup


_ENV_SECRETS = ("Sup3rS3cretPw", "abc12345xyz", "sk_test_51HfakeFAKEfake0000000000")


def _make_env_secret_project(kb_root: Path, tmp_path: Path, rel: str = ".env") -> Path:
    """A project whose verdict points into an unquoted `.env` file -- lines the redactor's patterns
    miss (`_` defeats `\\b`, no quotes), so only the secret_files rule can keep them out."""
    src_root = tmp_path / "env-src"
    (src_root / Path(rel).parent).mkdir(parents=True, exist_ok=True)
    (src_root / rel).write_text(
        "APP_NAME=lab\n"
        f"DB_PASSWORD={_ENV_SECRETS[0]}\n"
        f'MAIL_PASSWORD="{_ENV_SECRETS[1]}"\n'
        f"STRIPE_SECRET={_ENV_SECRETS[2]}\n",
        encoding="utf-8",
    )
    path = project_kb_path(kb_root, "envproj", src_root)
    kb = ProjectKB.open(path)
    kb.set_meta("target_root", str(src_root))
    kb.record(_verdict(fingerprint="fp-env", path=rel, start_line=2, decision="real"))
    kb.close()
    return path


@pytest.mark.parametrize("rel", [".env", "config/.env.production"])
def test_secret_file_verdict_never_exports_raw_contents(tmp_path: Path, rel: str) -> None:
    from sastrike.config import load_config

    kb_root = tmp_path / "kb"
    _make_env_secret_project(kb_root, tmp_path, rel)
    cfg = _fake_cfg(kb_root)
    cfg.analysis_set = load_config()[0].analysis_set  # the real secret_files patterns

    result = export_openai_jsonl(cfg, tmp_path / "out.jsonl")

    raw = (tmp_path / "out.jsonl").read_text(encoding="utf-8")
    for secret in _ENV_SECRETS:
        assert secret not in raw
    assert "(code unavailable)" in raw
    assert result.written == 1
    assert result.skipped_no_snippet == 1


def test_secret_file_rule_applies_even_without_analysis_set_on_cfg(tmp_path: Path) -> None:
    """A cfg without `analysis_set` (e.g. a duck-typed one) falls back to the shipped config's
    secret_files -- secure by default, never "no patterns, send everything"."""
    kb_root = tmp_path / "kb"
    _make_env_secret_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)

    export_openai_jsonl(cfg, tmp_path / "out.jsonl")

    raw = (tmp_path / "out.jsonl").read_text(encoding="utf-8")
    for secret in _ENV_SECRETS:
        assert secret not in raw


def test_export_refuses_to_overwrite_without_force(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)
    out = tmp_path / "out.jsonl"
    out.write_text("keep me\n", encoding="utf-8")

    with pytest.raises(ValueError, match="already exists"):
        export_openai_jsonl(cfg, out)
    assert out.read_text(encoding="utf-8") == "keep me\n"

    export_openai_jsonl(cfg, out, force=True)
    assert "keep me" not in out.read_text(encoding="utf-8")
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_force_still_refuses_a_symlink(tmp_path: Path) -> None:
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    cfg = _fake_cfg(kb_root)
    real_target = tmp_path / "real.jsonl"
    real_target.write_text("untouched\n", encoding="utf-8")
    link = tmp_path / "out.jsonl"
    link.symlink_to(real_target)

    with pytest.raises((ValueError, OSError)):
        export_openai_jsonl(cfg, link, force=True)
    assert real_target.read_text(encoding="utf-8") == "untouched\n"


def test_cli_export_existing_out_needs_force(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SASTRIKE_CONFIG_DIR", str(Path(__file__).resolve().parents[1] / "config"))
    kb_root = tmp_path / "kb"
    _make_lab_project(kb_root, tmp_path)
    _patch_kb_dir(monkeypatch, kb_root)
    out = tmp_path / "ft.jsonl"
    out.write_text("keep me\n", encoding="utf-8")

    result = runner.invoke(app, ["kb", "export", "--out", str(out)])
    assert result.exit_code == 1
    assert "--force" in result.output
    assert out.read_text(encoding="utf-8") == "keep me\n"

    result = runner.invoke(app, ["kb", "export", "--out", str(out), "--force"])
    assert result.exit_code == 0, result.output
    assert "keep me" not in out.read_text(encoding="utf-8")


def test_open_project_kb_closes_connection_if_set_meta_fails(tmp_path: Path, monkeypatch) -> None:
    from sastrike.kb import store as store_mod

    closed: list[bool] = []
    orig_close = store_mod.ProjectKB.close

    def _boom(self, key, value):
        raise RuntimeError("disk full")

    def _track_close(self):
        closed.append(True)
        orig_close(self)

    monkeypatch.setattr(store_mod.ProjectKB, "set_meta", _boom)
    monkeypatch.setattr(store_mod.ProjectKB, "close", _track_close)
    target_root = tmp_path / "target"
    target_root.mkdir()
    run = SimpleNamespace(
        cfg=SimpleNamespace(kb_path=lambda: tmp_path / "kb"),
        target=SimpleNamespace(name="lab", root=target_root),
    )
    with pytest.raises(RuntimeError):
        store_mod.open_project_kb(run)
    assert closed == [True]
