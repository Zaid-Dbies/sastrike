"""The first INCREMENTAL scan after a fingerprint-recipe upgrade must not carry an
old-recipe finding forward unchanged. A baseline finding with an OLD-recipe fingerprint and an ORIGINAL-text
snippet (`view="original"`, a raw secret in it) is re-scrubbed against THIS run's redacted view and
re-fingerprinted with the current recipe on load, so it collapses with the same finding the engines emit
again this run instead of appearing twice. No network, no model calls."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sastrike.config import load_config
from sastrike.contracts.finding import Confidence, Engine, Finding, FindingStatus, Location, Severity
from sastrike.contracts.index import ScanMode
from sastrike.index.builder import _snippet_source
from sastrike.index.fingerprint import finalize_fingerprint, fingerprint_is_final
from sastrike.orchestrator import approvals
from sastrike.orchestrator import loop as loop_mod
from sastrike.orchestrator.run import Run
from sastrike.target.loader import load_target

PATH = "config/database.php"
LINE = 5
SECRET = "Pre75-Leak-Value!"
BASELINE_ID = "baseline-pre75"
ORIGINAL_LINE = f"    'password' => '{SECRET}',"


def _target(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    (root / "config").mkdir(parents=True)
    (root / PATH).write_text(
        "<?php\n\nreturn [\n    'username' => 'app',\n" + ORIGINAL_LINE + "\n];\n", encoding="utf-8"
    )
    return root


def _old_recipe_fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(("v1", *parts)).encode("utf-8")).hexdigest()


def _engine_finding(*, snippet: str, fp: str, fp_loc: str, run_id: str, fid: str, extra: dict) -> Finding:
    return Finding(
        id=fid, fingerprint=fp, fingerprint_loc=fp_loc, engine=Engine.OPENGREP, rule_id="php.hardcoded-password",
        category="secret", title="Hardcoded password", description=f"Hardcoded password: {snippet.strip()}",
        cwe="CWE-798", severity=Severity.HIGH, confidence=Confidence.HIGH,
        location=Location(path=PATH, start_line=LINE), snippet=snippet, status=FindingStatus.VALIDATED,
        run_id=run_id, extra=extra,
    )


def _new_run(tmp_path: Path, root: Path) -> Run:
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.kb_dir = str(tmp_path / "kb")
    cfg.notifications.macos = False
    return Run.create(
        load_target(root), cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=1.0,
        mode=ScanMode.INCREMENTAL, baseline_run_id=BASELINE_ID,
    )


def _aset() -> SimpleNamespace:
    return SimpleNamespace(
        mode=ScanMode.INCREMENTAL, baseline_run_id=BASELINE_ID,
        entries=[SimpleNamespace(path=PATH, changed=False, included=True)],
    )


@pytest.mark.asyncio
async def test_carried_pre75_finding_is_rescrubbed_and_refingerprinted(tmp_path: Path) -> None:
    root = _target(tmp_path)
    run = _new_run(tmp_path, root)

    old_fp = _old_recipe_fingerprint("secret", PATH, "php.hardcoded-password", ORIGINAL_LINE.strip())
    old = _engine_finding(
        snippet=ORIGINAL_LINE, fp=old_fp, fp_loc=_old_recipe_fingerprint(old_fp, str(LINE)), run_id=BASELINE_ID,
        fid="baseline-f1", extra={"view": "original", "opengrep": {"lines": ORIGINAL_LINE}},
    )
    bdir = run.cfg.runs_path() / BASELINE_ID
    bdir.mkdir(parents=True)
    (bdir / "findings.jsonl").write_text(old.model_dump_json() + "\n", encoding="utf-8")

    aset = _aset()
    await loop_mod._step_carry_forward(run, aset)

    [carried] = loop_mod._current_findings(run)
    assert carried.extra["carried_forward"] is True
    assert carried.status == FindingStatus.VALIDATED  # state is carried, only identity/text are refreshed

    # Re-scrubbed against this run's redacted view: no raw secret anywhere in the carried record.
    record = (run.run_dir / "findings.jsonl").read_text(encoding="utf-8")
    assert SECRET not in record
    assert SECRET not in (run.run_dir / "events.jsonl").read_text(encoding="utf-8")
    assert "<REDACTED:" in carried.snippet and "'password' =>" in carried.snippet
    assert carried.extra["view"] == "redacted"
    assert carried.extra["original_snippet_sha256"] == hashlib.sha256(ORIGINAL_LINE.encode("utf-8")).hexdigest()

    # Re-fingerprinted with the current recipe.
    snippets = _snippet_source(run, aset)
    assert carried.fingerprint != old_fp
    assert fingerprint_is_final(carried, snippets=snippets)

    # ...so it collapses with the same finding the engines emit again this run (builder path: scrub, then
    # finalize), instead of appearing twice.
    fresh = finalize_fingerprint(
        snippets.scrub_finding(_engine_finding(
            snippet=ORIGINAL_LINE, fp="provisional", fp_loc="provisional", run_id=run.run_id, fid="fresh-1",
            extra={},
        )),
        snippets=snippets,
    )
    assert fresh.fingerprint == carried.fingerprint
    assert len(approvals.canonical_by_fingerprint([carried, fresh])) == 1


@pytest.mark.asyncio
async def test_carried_secret_finding_keeps_its_redactor_fingerprint(tmp_path: Path) -> None:
    """The redactor's own findings (engine=secrets) keep their redacted-line snippet and recipe: a finding
    in a secret file (.env, no redacted view) must not collapse to its line number."""
    root = _target(tmp_path)
    (root / ".env").write_text("DB_PASSWORD=Env-Secret-123\n", encoding="utf-8")
    run = _new_run(tmp_path, root)

    from sastrike.config import RedactionConfig
    from sastrike.redaction.redactor import Redactor

    redactor = Redactor(RedactionConfig())
    reds = redactor.scan_secret_file(root, ".env")
    [baseline_secret] = redactor.to_findings(reds, run_id=BASELINE_ID, target_root=root)
    bdir = run.cfg.runs_path() / BASELINE_ID
    bdir.mkdir(parents=True)
    (bdir / "findings.jsonl").write_text(baseline_secret.model_dump_json() + "\n", encoding="utf-8")

    aset = SimpleNamespace(
        mode=ScanMode.INCREMENTAL, baseline_run_id=BASELINE_ID,
        entries=[SimpleNamespace(path=".env", changed=False, included=False)],
    )
    await loop_mod._step_carry_forward(run, aset)
    [carried] = loop_mod._current_findings(run)
    assert carried.fingerprint == baseline_secret.fingerprint
    assert carried.snippet == baseline_secret.snippet and "<REDACTED:" in carried.snippet
    assert "Env-Secret-123" not in json.dumps(carried.model_dump(mode="json"))
