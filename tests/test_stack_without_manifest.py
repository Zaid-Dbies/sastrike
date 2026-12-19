"""A project's languages were read only from manifest files (requirements.txt, package.json,
composer.json, manage.py, ...). A folder of source files with none of them showed "No language
detected" on the estimate screen and "none detected" in the results. Worse, when one language had a
manifest and another did not, the engines of the language without one were skipped as irrelevant.

The files that will be scanned now count too: a language with files in the analysis set and no
manifest is listed as that language's plain stack."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sastrike.config import load_config
from sastrike.contracts.index import Stack
from sastrike.engine.registry import build_adapters, load_engines_config
from sastrike.target.analysis_set import build_analysis_set
from sastrike.target.loader import load_target
from sastrike.target.stack_detect import detect_stacks


@pytest.fixture(scope="module")
def cfg():
    sastrike_cfg, _, _ = load_config()
    return sastrike_cfg.analysis_set


def _project(root: Path, files: dict[str, str]):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return load_target(root)


def _aset(tmp_path: Path, cfg, files: dict[str, str]):
    target = _project(tmp_path / "app", files)
    return build_analysis_set(target, cfg, detect_stacks(target.root))


def _stacks(aset) -> list[tuple[str, str]]:
    return [(s.stack.value, s.root) for s in aset.stacks]


def test_python_files_with_no_manifest_are_still_a_python_project(tmp_path: Path, cfg) -> None:
    aset = _aset(tmp_path, cfg, {"flaskapp/app.py": "x = 1\n", "djangoapp/views.py": "y = 2\n", "djangoapp/urls.py": "z = 3\n"})
    assert _stacks(aset) == [("python", ".")]
    assert aset.stacks[0].evidence == ["3 .py files, no manifest file"]
    assert {e.stack for e in aset.entries if e.included} == {Stack.PYTHON_GENERIC}


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"public/index.php": "<?php echo 1;\n"}, [("php", ".")]),
        ({"src/app.ts": "export const a = 1;\n", "src/b.js": "var b = 2;\n"}, [("js", ".")]),
        ({"a.py": "x = 1\n", "web/app.js": "var a = 1;\n", "old/index.php": "<?php\n"}, [("js", "."), ("php", "."), ("python", ".")]),
    ],
)
def test_every_language_with_files_and_no_manifest_is_listed(tmp_path: Path, cfg, files, expected) -> None:
    assert _stacks(_aset(tmp_path, cfg, files)) == expected


def test_one_file_says_file_not_files(tmp_path: Path, cfg) -> None:
    assert _aset(tmp_path, cfg, {"index.php": "<?php\n"}).stacks[0].evidence == ["1 .php file, no manifest file"]


def test_a_language_found_by_its_manifest_is_not_listed_twice(tmp_path: Path, cfg) -> None:
    aset = _aset(tmp_path, cfg, {"requirements.txt": "flask==3.0\n", "app.py": "x = 1\n"})
    assert _stacks(aset) == [("python-flask", ".")]


def test_a_language_with_no_manifest_is_added_after_the_ones_that_have_one(tmp_path: Path, cfg) -> None:
    """The manifest stacks keep their place (some engines label their run with the first one)."""
    files = {"requirements.txt": "django\n", "manage.py": "x = 1\n", "static/app.js": "var a = 1;\n"}
    aset = _aset(tmp_path, cfg, files)
    assert _stacks(aset) == [("python-django", "."), ("js", ".")]
    by_path = {e.path: e.stack for e in aset.entries if e.included}
    assert by_path["manage.py"] == Stack.PYTHON_DJANGO and by_path["static/app.js"] == Stack.JS_GENERIC


def test_the_engines_of_a_language_with_no_manifest_are_not_skipped(tmp_path: Path, cfg) -> None:
    """package.json made this a "js" project, and the Python engines were then left out although half
    the code is Python."""
    files = {"package.json": json.dumps({"dependencies": {"express": "^4"}}), "server.js": "var a = 1;\n", "tools/job.py": "x = 1\n"}
    aset = _aset(tmp_path, cfg, files)
    assert _stacks(aset) == [("js-node", "."), ("python", ".")]

    _, _, settings = load_config()
    from sastrike.config import DEFAULT_CONFIG_DIR

    engines_cfg = load_engines_config(Path(settings.sastrike_config_dir) if settings.sastrike_config_dir else DEFAULT_CONFIG_DIR)
    names = {a.name for a in build_adapters(engines_cfg, {s.stack for s in aset.stacks})}
    assert {"python-ast", "bandit", "tsapi"} <= names
    assert not any(name.startswith("php") for name in names)
    # what it was before: only the language that had a manifest
    before = {a.name for a in build_adapters(engines_cfg, {Stack.JS_NODE})}
    assert "python-ast" not in before and "bandit" not in before


def test_files_that_are_not_scanned_do_not_make_a_language(tmp_path: Path, cfg) -> None:
    files = {
        "requirements.txt": "flask\n",
        "app.py": "x = 1\n",
        "node_modules/lib/index.js": "var a = 1;\n",
        "static/jquery.min.js": "var b = 2;\n",
        "vendor/pkg/a.php": "<?php\n",
    }
    assert _stacks(_aset(tmp_path, cfg, files)) == [("python-flask", ".")]


def test_a_folder_with_no_code_still_has_no_language(tmp_path: Path, cfg) -> None:
    assert _aset(tmp_path, cfg, {"README.md": "hello\n", "notes.txt": "x\n"}).stacks == []


async def test_the_run_records_the_languages_the_estimate_screen_shows(tmp_path: Path) -> None:
    """The estimate and results screens read the list from the run's manifest."""
    from sastrike.orchestrator import loop as loop_mod
    from sastrike.orchestrator.run import Run

    target = _project(tmp_path / "app", {"flaskapp/app.py": "x = 1\n"})
    sastrike_cfg, models_cfg, settings = load_config()
    sastrike_cfg.runs_dir = str(tmp_path / "runs")
    sastrike_cfg.redaction.consent_file = str(tmp_path / "consent.json")
    run = Run.create(target, cfg=sastrike_cfg, models_cfg=models_cfg, settings=settings, budget_usd=10.0, smoke=True)

    aset = await loop_mod._step_analysis_set(run)

    assert _stacks(aset) == [("python", ".")]
    saved = json.loads((run.run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert [(s["stack"], s["root"]) for s in saved["stacks"]] == [("python", ".")]
