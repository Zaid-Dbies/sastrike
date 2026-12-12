"""Integration test for the core pipeline against a tiny tmp target. No network calls: the
NoopAgents make none, so nothing is faked at the router/backend level — this exercises the real
target/redaction/governor/router/orchestrator wiring end to end."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fake_secrets import AWS_KEY

from sastrike.config import load_config
from sastrike.contracts.index import ScanMode
from sastrike.orchestrator.loop import execute
from sastrike.orchestrator.modes import resolve_scan_mode
from sastrike.orchestrator.run import Run, RunStatus
from sastrike.target.baseline import load_baseline
from sastrike.target.loader import load_target


def _make_target(tmp_path: Path) -> Path:
    root = tmp_path / "sample-app"
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text("import os\n\ndef handler(req):\n    return os.getenv('X')\n", encoding="utf-8")
    (root / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (root / ".env").write_text('DB_PASSWORD="supersecretvalue123"\n', encoding="utf-8")
    return root


def _isolated_config(tmp_path: Path):
    cfg, models_cfg, settings = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    # Never touch the real ~/.sastrike/consent.json from a test.
    cfg.redaction.consent_file = str(tmp_path / "consent.json")
    return cfg, models_cfg, settings


def _fresh_run(
    tmp_path: Path,
    root: Path,
    *,
    budget_usd: float,
    smoke: bool = False,
    mode: ScanMode = ScanMode.FULL,
    baseline_run_id: str | None = None,
) -> Run:
    cfg, models_cfg, settings = _isolated_config(tmp_path)
    target = load_target(root)
    return Run.create(
        target,
        cfg=cfg,
        models_cfg=models_cfg,
        settings=settings,
        budget_usd=budget_usd,
        smoke=smoke,
        mode=mode,
        baseline_run_id=baseline_run_id,
    )


def _make_target_with_secret(tmp_path: Path, root_name: str = "sample-app2") -> Path:
    root = tmp_path / root_name
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text(
        "import os\n\ndef handler(req):\n    return os.getenv('X')\n", encoding="utf-8"
    )
    (root / "app" / "other.py").write_text("def noop():\n    return 1\n", encoding="utf-8")
    (root / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (root / ".env").write_text('DB_PASSWORD="supersecretvalue123"\n', encoding="utf-8")
    return root


def _findings(run: Run) -> list[dict]:
    path = run.run_dir / "findings.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _final_findings_by_id(findings: list[dict]) -> list[dict]:
    """findings.jsonl is append-only (one line per status transition) -> last line per id wins."""
    last: dict[str, dict] = {}
    for f in findings:
        last[f["id"]] = f
    return list(last.values())


@pytest.mark.asyncio
async def test_dry_run_stops_after_consent_step(tmp_path: Path) -> None:
    root = _make_target(tmp_path)
    run = _fresh_run(tmp_path, root, budget_usd=10.0)

    manifest = await execute(run, yes=False, dry_run=True, interactive_consent=None)

    assert manifest.status == RunStatus.AWAITING_CONSENT
    assert (run.run_dir / "aset.json").exists()
    assert (run.run_dir / "estimate.json").exists()
    assert not (run.run_dir / "redacted").exists()
    assert not (run.run_dir / "findings.jsonl").exists()


@pytest.mark.asyncio
async def test_full_smoke_run_completes_redacts_and_emits_secret_findings(tmp_path: Path) -> None:
    root = _make_target(tmp_path)
    run = _fresh_run(tmp_path, root, budget_usd=10.0, smoke=True)

    manifest = await execute(run, yes=True, dry_run=False, interactive_consent=None)

    assert manifest.status == RunStatus.COMPLETED
    assert (run.run_dir / "redacted" / "app" / "main.py").exists()
    assert not (run.run_dir / "redacted" / ".env").exists()  # secret files are scanned, never copied

    findings_path = run.run_dir / "findings.jsonl"
    assert findings_path.exists()
    findings = [json.loads(line) for line in findings_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(f["engine"] == "secrets" for f in findings)
    secret_finding = next(f for f in findings if f["engine"] == "secrets")
    assert "supersecretvalue123" not in secret_finding["snippet"]

    # Checkpoint recorded every unit; events persisted for dashboard replay.
    assert run.checkpoint.is_done("analysis-set:main")
    assert any(u.startswith("agents-noop:") for u in run.checkpoint.completed_units)
    assert (run.run_dir / "events.jsonl").exists()


@pytest.mark.asyncio
async def test_resume_is_idempotent_and_skips_completed_units(tmp_path: Path) -> None:
    root = _make_target(tmp_path)
    run = _fresh_run(tmp_path, root, budget_usd=10.0, smoke=True)
    manifest = await execute(run, yes=True, dry_run=False, interactive_consent=None)
    assert manifest.status == RunStatus.COMPLETED
    completed_units_before = set(run.checkpoint.completed_units)

    cfg, models_cfg, settings = _isolated_config(tmp_path)
    resumed = Run.load(run.run_id, cfg, models_cfg, settings)
    assert set(resumed.checkpoint.completed_units) == completed_units_before

    manifest2 = await execute(resumed, yes=True, dry_run=False, interactive_consent=None)
    assert manifest2.status == RunStatus.COMPLETED
    # No unit is lost or duplicated across the resume.
    assert set(resumed.checkpoint.completed_units) == completed_units_before


@pytest.mark.asyncio
async def test_run_pauses_when_estimate_exceeds_budget(tmp_path: Path) -> None:
    root = _make_target(tmp_path)
    run = _fresh_run(tmp_path, root, budget_usd=0.0000001, smoke=True)

    manifest = await execute(run, yes=True, dry_run=False, interactive_consent=None)

    assert manifest.status == RunStatus.PAUSED
    assert not (run.run_dir / "redacted").exists()


@pytest.mark.asyncio
async def test_consent_declined_fails_the_run(tmp_path: Path) -> None:
    root = _make_target(tmp_path)
    run = _fresh_run(tmp_path, root, budget_usd=10.0)

    manifest = await execute(run, yes=False, dry_run=False, interactive_consent=lambda banner: False)

    assert manifest.status == RunStatus.FAILED
    assert not (run.run_dir / "redacted").exists()


# ----------------------------------------------------------------------------- incremental scan mode


@pytest.mark.asyncio
async def test_full_run_writes_baseline_and_second_run_auto_resolves_incremental_zero_changed(
    tmp_path: Path,
) -> None:
    root = _make_target_with_secret(tmp_path)
    cfg, models_cfg, settings = _isolated_config(tmp_path)
    target = load_target(root)

    run1 = Run.create(
        target, cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, mode=ScanMode.FULL
    )
    manifest1 = await execute(run1, yes=True, dry_run=False, interactive_consent=None)
    assert manifest1.status == RunStatus.COMPLETED

    baseline = load_baseline(cfg.runs_path(), target)
    assert baseline is not None
    assert baseline.run_id == run1.run_id

    # "auto" (the default) resolves to incremental once a baseline exists, with nothing touched.
    mode2 = resolve_scan_mode(None, "auto", baseline)
    assert mode2 == ScanMode.INCREMENTAL

    run2 = _fresh_run(tmp_path, root, budget_usd=10.0, mode=mode2, baseline_run_id=baseline.run_id)
    manifest2 = await execute(run2, yes=True, dry_run=False, interactive_consent=None)
    assert manifest2.status == RunStatus.COMPLETED

    aset2 = json.loads((run2.run_dir / "aset.json").read_text(encoding="utf-8"))
    assert aset2["mode"] == "incremental"
    assert aset2["changed_files"] == 0
    assert aset2["baseline_run_id"] == run1.run_id

    # Estimator ran on the changed-tokens driver (~0) -> just fixed overhead, nowhere near the full tree.
    estimate1 = json.loads((run1.run_dir / "estimate.json").read_text(encoding="utf-8"))
    estimate2 = json.loads((run2.run_dir / "estimate.json").read_text(encoding="utf-8"))
    assert estimate2["included_tokens"] < estimate1["included_tokens"]
    assert any("incremental:" in line for line in estimate2["explanation"])

    # No file was re-redacted; every prior finding was carried forward with last_seen bumped and
    # first_seen preserved.
    assert not (run2.run_dir / "redacted").exists() or list((run2.run_dir / "redacted").rglob("*")) == []

    finals1 = _final_findings_by_id(_findings(run1))
    finals2 = _final_findings_by_id(_findings(run2))
    assert len(finals1) >= 1

    carried = [f for f in finals2 if f.get("extra", {}).get("carried_forward")]
    assert len(carried) == len(finals1)
    by_fingerprint1 = {f["fingerprint"]: f for f in finals1}
    for f in carried:
        assert f["extra"]["carried_forward"] is True  # findings.jsonl record: flag lives in `extra`
        original = by_fingerprint1[f["fingerprint"]]
        assert f["first_seen"] == original["first_seen"]
        assert f["last_seen"] >= original["last_seen"]
        assert f["run_id"] == run2.run_id
        assert f["status"] == original["status"]


@pytest.mark.asyncio
async def test_incremental_modified_file_is_rescanned_others_carried(tmp_path: Path) -> None:
    root = _make_target_with_secret(tmp_path)
    cfg, models_cfg, settings = _isolated_config(tmp_path)
    target = load_target(root)

    run1 = Run.create(
        target, cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, mode=ScanMode.FULL
    )
    manifest1 = await execute(run1, yes=True, dry_run=False, interactive_consent=None)
    assert manifest1.status == RunStatus.COMPLETED
    baseline = load_baseline(cfg.runs_path(), target)
    assert baseline is not None

    # Introduce a brand-new secret in other.py; main.py and .env are untouched.
    (root / "app" / "other.py").write_text(
        f"AWS_KEY = '{AWS_KEY}'\n\ndef noop():\n    return 1\n", encoding="utf-8"
    )

    run2 = _fresh_run(tmp_path, root, budget_usd=10.0, mode=ScanMode.INCREMENTAL, baseline_run_id=baseline.run_id)
    manifest2 = await execute(run2, yes=True, dry_run=False, interactive_consent=None)
    assert manifest2.status == RunStatus.COMPLETED

    # Exactly the changed file was re-redacted; the unchanged included file was not.
    assert (run2.run_dir / "redacted" / "app" / "other.py").exists()
    assert not (run2.run_dir / "redacted" / "app" / "main.py").exists()

    finals2 = _final_findings_by_id(_findings(run2))
    fresh = [f for f in finals2 if not f.get("extra", {}).get("carried_forward")]
    carried = [f for f in finals2 if f.get("extra", {}).get("carried_forward")]

    assert len(fresh) == 1
    new_finding = fresh[0]
    assert new_finding["location"]["path"] == "app/other.py"
    assert new_finding["first_seen"] == new_finding["last_seen"]

    assert len(carried) >= 1
    assert all(f["location"]["path"] != "app/other.py" for f in carried)


@pytest.mark.asyncio
async def test_paused_run_does_not_update_the_baseline(tmp_path: Path) -> None:
    root = _make_target(tmp_path)
    cfg, models_cfg, settings = _isolated_config(tmp_path)
    target = load_target(root)

    run1 = Run.create(
        target, cfg=cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, mode=ScanMode.FULL
    )
    manifest1 = await execute(run1, yes=True, dry_run=False, interactive_consent=None)
    assert manifest1.status == RunStatus.COMPLETED
    baseline1 = load_baseline(cfg.runs_path(), target)
    assert baseline1 is not None

    run2 = _fresh_run(
        tmp_path, root, budget_usd=0.0000001, mode=ScanMode.INCREMENTAL, baseline_run_id=baseline1.run_id
    )
    manifest2 = await execute(run2, yes=True, dry_run=False, interactive_consent=None)
    assert manifest2.status == RunStatus.PAUSED

    baseline_after = load_baseline(cfg.runs_path(), target)
    assert baseline_after is not None
    assert baseline_after.run_id == baseline1.run_id  # untouched by the paused run
