from __future__ import annotations

import os
from pathlib import Path

import pytest

from sastrike.config import load_config
from sastrike.contracts.index import ExclusionReason, Language, ScanMode, Stack, StackDetection
from sastrike.target.analysis_set import (
    build_analysis_set,
    iter_changed,
    iter_included,
    language_for,
    stack_for,
)
from sastrike.target.baseline import Baseline
from sastrike.target.loader import load_target
from sastrike.target.stack_detect import detect_stacks

FIXTURE = Path(__file__).parent / "fixtures" / "sample-polyglot"


@pytest.fixture(scope="module")
def cfg():
    sastrike_cfg, _, _ = load_config()
    return sastrike_cfg.analysis_set


@pytest.fixture(scope="module")
def target():
    return load_target(FIXTURE)


@pytest.fixture(scope="module")
def stacks(target):
    return detect_stacks(target.root)


@pytest.fixture(scope="module")
def aset(target, cfg, stacks):
    return build_analysis_set(target, cfg, stacks)


def _entry(aset, path):
    for e in aset.entries:
        if e.path == path:
            return e
    raise AssertionError(f"no entry for {path}")


def _count_real_files(root: Path) -> int:
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        count += len(filenames)
    return count


# --------------------------------------------------------------- determinism / coverage
def test_entries_sorted_by_path(aset):
    paths = [e.path for e in aset.entries]
    assert paths == sorted(paths)


def test_every_file_in_tree_appears_exactly_once(aset):
    on_disk = _count_real_files(FIXTURE)
    assert len(aset.entries) == on_disk
    paths = [e.path for e in aset.entries]
    assert len(paths) == len(set(paths))


def test_build_is_deterministic(target, cfg, stacks):
    a1 = build_analysis_set(target, cfg, stacks)
    a2 = build_analysis_set(target, cfg, stacks)
    assert [(e.path, e.included, e.reason) for e in a1.entries] == [
        (e.path, e.included, e.reason) for e in a2.entries
    ]


# --------------------------------------------------------------- specific exclusion reasons
def test_env_file_is_secret_file(aset):
    e = _entry(aset, ".env")
    assert e.included is False
    assert e.reason == ExclusionReason.SECRET_FILE


def test_pem_key_is_secret_file(aset):
    e = _entry(aset, "keys/server.pem")
    assert e.included is False
    assert e.reason == ExclusionReason.SECRET_FILE


def test_vendor_dir_excluded_as_vendor(aset):
    e = _entry(aset, "vendor/foo/bar.php")
    assert e.included is False
    assert e.reason == ExclusionReason.VENDOR


def test_node_modules_excluded_as_vendor(aset):
    e = _entry(aset, "frontend/node_modules/react/index.js")
    assert e.included is False
    assert e.reason == ExclusionReason.VENDOR


def test_venv_excluded_as_vendor(aset):
    e = _entry(aset, ".venv/lib/x.py")
    assert e.included is False
    assert e.reason == ExclusionReason.VENDOR


def test_storage_excluded(aset):
    e = _entry(aset, "storage/logs/laravel.log")
    assert e.included is False
    assert e.reason == ExclusionReason.STORAGE


def test_public_build_excluded_as_build_artifact(aset):
    e = _entry(aset, "public/build/app.min.js")
    assert e.included is False
    assert e.reason == ExclusionReason.BUILD_ARTIFACT


def test_frontend_dist_excluded_as_build_artifact(aset):
    e = _entry(aset, "frontend/dist/bundle.js")
    assert e.included is False
    assert e.reason == ExclusionReason.BUILD_ARTIFACT


def test_migrations_excluded_as_generated(aset):
    e = _entry(aset, "database/migrations/2024_01_01_create_users.php")
    assert e.included is False
    assert e.reason == ExclusionReason.GENERATED


def test_binary_png_excluded(aset):
    e = _entry(aset, "public/logo.png")
    assert e.included is False
    assert e.reason == ExclusionReason.BINARY


def test_large_file_excluded_too_large(aset, cfg):
    e = _entry(aset, "app/Http/Controllers/HugeGeneratedController.php")
    assert e.included is False
    assert e.reason == ExclusionReason.TOO_LARGE
    assert e.size_bytes > cfg.max_file_bytes


def test_symlink_outside_root_excluded_user_exclude(aset):
    e = _entry(aset, "app/Http/Controllers/escape_link.php")
    assert e.included is False
    assert e.reason == ExclusionReason.USER_EXCLUDE


# --------------------------------------------------------------- included files, languages, stacks
def test_user_controller_included_as_php_laravel(aset):
    e = _entry(aset, "app/Http/Controllers/UserController.php")
    assert e.included is True
    assert e.reason is None
    assert e.language == Language.PHP
    assert e.stack == Stack.PHP_LARAVEL


def test_blade_view_language_is_blade_not_php(aset):
    e = _entry(aset, "resources/views/profile.blade.php")
    assert e.included is True
    assert e.language == Language.BLADE


def test_react_app_jsx_included_with_react_stack(aset):
    e = _entry(aset, "frontend/src/App.jsx")
    assert e.included is True
    assert e.language == Language.JSX
    assert e.stack == Stack.JS_REACT


def test_python_script_included_as_python(aset):
    e = _entry(aset, "scripts/tool.py")
    assert e.included is True
    assert e.language == Language.PYTHON
    assert e.stack == Stack.PYTHON_FLASK


def test_config_services_php_included(aset):
    e = _entry(aset, "config/services.php")
    assert e.included is True
    assert e.language == Language.PHP


# --------------------------------------------------------------- language_for
def test_language_for_blade_before_php(cfg):
    assert language_for("resources/views/profile.blade.php", cfg) == Language.BLADE
    assert language_for("app/Foo.php", cfg) == Language.PHP


def test_language_for_unknown_extension_is_other(cfg):
    assert language_for("some/file.rb", cfg) == Language.OTHER


# --------------------------------------------------------------- stack_for
def test_stack_for_longest_root_wins():
    stacks = [
        StackDetection(stack=Stack.PHP_LARAVEL, root=".", evidence=["composer.json"], version=None),
        StackDetection(stack=Stack.JS_REACT, root="frontend", evidence=["package.json"], version=None),
    ]
    assert stack_for("frontend/src/App.jsx", stacks) == Stack.JS_REACT
    assert stack_for("app/Foo.php", stacks) == Stack.PHP_LARAVEL


def test_stack_for_python_file_under_laravel_root_is_still_python_language(cfg):
    # "language sanity": a .py file's language must stay python regardless of which stack claims it.
    stacks = [StackDetection(stack=Stack.PHP_LARAVEL, root=".", evidence=["composer.json"], version=None)]
    assert language_for("scripts/tool.py", cfg) == Language.PYTHON
    # stack_for may still attribute it to the laravel root; language_for is unaffected either way.
    assert stack_for("scripts/tool.py", stacks) == Stack.PHP_LARAVEL


def test_stack_for_no_match_returns_none():
    assert stack_for("some/file.txt", []) is None


# --------------------------------------------------------------- aggregates / iter_included
def test_aset_counts_consistent(aset):
    included = list(iter_included(aset))
    assert len(included) == aset.included_files
    assert all(e.included for e in included)
    assert sum(e.size_bytes for e in included) == aset.included_bytes
    assert sum(e.est_tokens for e in included) == aset.included_tokens


def test_excluded_by_reason_totals(aset):
    excluded = [e for e in aset.entries if not e.included]
    assert len(excluded) == aset.excluded_files
    assert sum(aset.excluded_by_reason.values()) == aset.excluded_files
    assert aset.excluded_by_reason.get(ExclusionReason.SECRET_FILE.value, 0) >= 2  # .env + keys/server.pem


def test_est_tokens_formula(aset):
    import math

    for e in aset.entries:
        assert e.est_tokens == math.ceil(e.size_bytes / 3.5)


# --------------------------------------------------------------- digests / incremental mode
def test_digest_is_none_for_binary_and_vendor_excluded(aset):
    # NO_DIGEST_REASONS: never hash structurally-huge/irrelevant dirs (vendor/node_modules) or binaries.
    assert _entry(aset, "public/logo.png").digest is None
    assert _entry(aset, "vendor/foo/bar.php").digest is None


def test_digest_present_for_included_file(aset):
    e = _entry(aset, "app/Http/Controllers/UserController.php")
    assert e.digest is not None
    assert len(e.digest) == 64  # sha256 hex


def test_full_mode_every_included_entry_is_changed(aset):
    assert aset.mode == ScanMode.FULL
    assert aset.changed_files == aset.included_files
    assert aset.changed_tokens == aset.included_tokens
    assert all(e.changed for e in aset.entries if e.included)
    assert list(iter_changed(aset)) == list(iter_included(aset))


def _incremental_target(tmp_path: Path):
    root = tmp_path / "proj"
    (root / "app").mkdir(parents=True)
    (root / "app" / "a.py").write_text("print('a')\n", encoding="utf-8")
    (root / "app" / "b.py").write_text("print('b')\n", encoding="utf-8")
    return load_target(root)


def _baseline_from(aset, target, run_id="r1") -> Baseline:
    return Baseline(
        target_root=aset.target_root,
        target_name=target.name,
        run_id=run_id,
        digests={e.path: e.digest for e in aset.entries if e.included},
        mode=ScanMode.FULL,
    )


def test_incremental_identical_tree_has_zero_changed(tmp_path, cfg):
    target = _incremental_target(tmp_path)
    stacks = detect_stacks(target.root)
    first = build_analysis_set(target, cfg, stacks, mode=ScanMode.FULL)
    baseline = _baseline_from(first, target)

    second = build_analysis_set(target, cfg, stacks, baseline=baseline, mode=ScanMode.INCREMENTAL)
    assert second.mode == ScanMode.INCREMENTAL
    assert second.baseline_run_id == "r1"
    assert second.changed_files == 0
    assert second.changed_tokens == 0
    assert list(iter_changed(second)) == []


def test_incremental_modified_file_is_the_only_change(tmp_path, cfg):
    target = _incremental_target(tmp_path)
    stacks = detect_stacks(target.root)
    first = build_analysis_set(target, cfg, stacks, mode=ScanMode.FULL)
    baseline = _baseline_from(first, target)

    (target.root / "app" / "a.py").write_text("print('a-modified')\n", encoding="utf-8")

    second = build_analysis_set(target, cfg, stacks, baseline=baseline, mode=ScanMode.INCREMENTAL)
    assert second.changed_files == 1
    assert {e.path for e in iter_changed(second)} == {"app/a.py"}


def test_incremental_added_file_counts_as_changed(tmp_path, cfg):
    target = _incremental_target(tmp_path)
    stacks = detect_stacks(target.root)
    first = build_analysis_set(target, cfg, stacks, mode=ScanMode.FULL)
    baseline = _baseline_from(first, target)

    (target.root / "app" / "c.py").write_text("print('c')\n", encoding="utf-8")

    second = build_analysis_set(target, cfg, stacks, baseline=baseline, mode=ScanMode.INCREMENTAL)
    assert second.changed_files == 1
    assert {e.path for e in iter_changed(second)} == {"app/c.py"}


def test_incremental_with_no_baseline_behaves_like_full(tmp_path, cfg):
    target = _incremental_target(tmp_path)
    stacks = detect_stacks(target.root)
    aset = build_analysis_set(target, cfg, stacks, baseline=None, mode=ScanMode.INCREMENTAL)
    assert aset.mode == ScanMode.FULL
    assert aset.baseline_run_id is None
    assert aset.changed_files == aset.included_files


# --------------------------------------------------------------- walk-pruning correctness


def _built_target(tmp_path, builder) -> tuple:
    """Build a fresh target tree under tmp_path, load it, detect stacks, and build its analysis set
    against the real (fixed) config/sastrike.yaml — for cases that need a directory layout the shared
    `sample-polyglot` fixture doesn't have."""
    sastrike_cfg, _, _ = load_config()
    target_root = tmp_path / "target"
    target_root.mkdir()
    builder(target_root)
    target = load_target(target_root)
    stacks = detect_stacks(target.root)
    return build_analysis_set(target, sastrike_cfg.analysis_set, stacks)


def test_nested_override_storage_vendor_resolves_to_vendor_not_storage(tmp_path):
    """First-matching-rule-wins must still hold for a file inside an already-pruned directory:
    `storage/vendor/x.php` matches BOTH `**/vendor/**` (rule 1) and `**/storage/**` (the rule that
    triggers pruning `storage/` itself, much later in the list) — the earlier, more specific rule
    (`vendor`) must win, not whichever reason triggered the prune."""

    def build(root):
        d = root / "storage" / "vendor"
        d.mkdir(parents=True)
        (d / "x.php").write_text("<?php\n", encoding="utf-8")

    aset = _built_target(tmp_path, build)
    e = _entry(aset, "storage/vendor/x.php")
    assert e.included is False
    assert e.reason == ExclusionReason.VENDOR


def test_symlink_escaping_root_inside_vendor_is_user_excluded(tmp_path):
    """Symlink-escape hardening must still apply to a file inside an already-pruned directory
    (vendor/node_modules/storage/…), not just the ordinary, non-pruned walk: a symlink under `vendor/`
    that resolves outside the target root must be tagged USER_EXCLUDE (size from `lstat`, never
    followed), not silently swept into the pruned subtree with the vendor reason and its target's
    real size."""

    def build(root):
        outside = root.parent / "outside-secret.txt"
        outside.write_text("super secret\n", encoding="utf-8")
        vendor = root / "vendor"
        vendor.mkdir()
        (vendor / "escape.php").symlink_to(outside)

    aset = _built_target(tmp_path, build)
    e = _entry(aset, "vendor/escape.php")
    assert e.included is False
    assert e.reason == ExclusionReason.USER_EXCLUDE


def test_assets_private_vendor_excluded_first_party_assets_js_included(tmp_path):
    """Narrowed exclude rule: `**/assets/private/**` (the vendored-bundle case measured on Juice Shop) stays
    excluded for both JS and non-JS files in it; first-party `resources/assets/js/*.js` is no longer
    swept up by the old blanket `**/assets/**/*.js` rule. Fails on the pre-narrowing sastrike.yaml: the
    old rule excluded app.js too (any .js under any assets/ dir) and never touched threejs-demo.html
    (not a .js file)."""

    def build(root):
        first_party = root / "resources" / "assets" / "js"
        first_party.mkdir(parents=True)
        (first_party / "app.js").write_text("console.log('first party');\n", encoding="utf-8")

        vendored = root / "frontend" / "src" / "assets" / "private"
        vendored.mkdir(parents=True)
        (vendored / "three.min.js").write_text("/* vendored */\n", encoding="utf-8")
        (vendored / "threejs-demo.html").write_text("<html></html>\n", encoding="utf-8")

    aset = _built_target(tmp_path, build)

    app_js = _entry(aset, "resources/assets/js/app.js")
    assert app_js.included is True

    three = _entry(aset, "frontend/src/assets/private/three.min.js")
    assert three.included is False
    assert three.reason == ExclusionReason.VENDOR

    demo = _entry(aset, "frontend/src/assets/private/threejs-demo.html")
    assert demo.included is False
    assert demo.reason == ExclusionReason.VENDOR
