"""Free rule gate: before an approved Research Center rule is activated it is run — alone — over
every answer-key target whose code covers its language, and any finding that lands on a decoy
(`is_vulnerable: false`) location fails it. Costs nothing (local Opengrep only), never downloads, and
never passes a rule it could not actually test.

Matching (per finding, first rule wins):
  1. inside a decoy's exact line range (no slack, any category)       -> decoy hit
  2. matches a vulnerable entry (`score.matches`, category + ±3 slack) -> vuln hit
  3. near a decoy (±3 slack, any category)                             -> decoy hit
  4. otherwise                                                         -> unmatched
Decoys are matched by LOCATION ONLY: a candidate rule's findings carry the rule's own category, and a
rule flagging a known-safe spot is exactly the failure this gate exists to catch, whatever it calls it.
Vulnerable entries keep the category check (mirrors `score.score`, which gives a vuln match precedence
over a nearby decoy) so a correct hit next to a paired decoy is not misread as a decoy hit — but a
finding squarely on the decoy's own lines always counts against the rule.

What a pass does and does not prove: only that the rule did not flag any of the known-safe traps
(decoys) in the answer keys it was run on. So EVERY language the rule declares must have been run on at
least one target whose key has >=1 decoy in that language (decoys mapped to languages by file extension);
otherwise the rule fails with "cannot test <lang>: no answer key with decoys for it". A key with no
decoys cannot qualify a rule for any language. The pass/fail reason always lists the targets
tested, targets skipped (code absent) and the count of findings matching nothing in the key.

The known-safe traps must also be of the rule's OWN defect family. A PHP "xxe"
rule run where the only PHP decoys are sqli/xss proves nothing about xxe, so for every declared language
the tested targets must include >=1 decoy in that language AND the rule's category family
(`eval.families.family_name`); otherwise "cannot test <category> in <lang>: no answer key with a
same-category decoy for it". The rule's category comes from the suggestion (`category=`) or the first
rule's `metadata.category`; a rule with neither fails as untestable.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from sastrike.config import REPO_ROOT
from sastrike.eval.families import family_name
from sastrike.eval.importers import import_sarif
from sastrike.eval.score import Entry, load_ground_truth, matches

_NO_KEY_HINT = " — a new rule is only adopted after it is tested against an answer key (targets/<name>/GROUND-TRUTH.yaml), and none is installed"

# Where each answer key lives (GROUND-TRUTH.yaml).
ANSWER_KEY_TARGETS: dict[str, Path] = {
    "lab-laravel": REPO_ROOT / "targets" / "lab-laravel",
    "juice-shop": REPO_ROOT / "targets" / "juice-shop",
    "vulpy-lab": REPO_ROOT / "targets" / "vulpy-lab",
}

# Targets whose code is NOT stored next to the key: the code is the user's own download, and the
# key's paths are relative to that root.
_CODE_ROOT_OVERRIDES: dict[str, Path] = {
    "juice-shop": Path("~/Downloads/juice-shop-master").expanduser(),
}

SCAN_TIMEOUT_S = 300
SLACK = 3

# Opengrep language names / aliases -> the canonical name used below.
_LANG_ALIASES = {
    "php": "php",
    "python": "python", "py": "python", "python3": "python",
    "javascript": "javascript", "js": "javascript",
    "typescript": "typescript", "ts": "typescript",
}

_EXT_TO_LANG = {
    ".php": "php",
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
}

NOT_INSTALLED = "opengrep not installed — cannot test"

Runner = Callable[..., Any]


class GateResult(BaseModel):
    passed: bool
    reason: str
    decoy_hits: list[str] = Field(default_factory=list)
    vuln_hits: list[str] = Field(default_factory=list)
    unmatched: int = 0
    targets_tested: list[str] = Field(default_factory=list)
    targets_skipped: list[str] = Field(default_factory=list)


def code_root(name: str) -> Path | None:
    """The directory holding target `name`'s code, or None if it is not on this machine."""
    root = _CODE_ROOT_OVERRIDES.get(name, ANSWER_KEY_TARGETS[name])
    return root if root.is_dir() else None


def _entry_languages(entries: list[Entry]) -> set[str]:
    """Languages (by file extension, `_EXT_TO_LANG`) of every location in `entries`."""
    langs: set[str] = set()
    for e in entries:
        for f, _ in e.locations():
            lang = _EXT_TO_LANG.get(Path(f).suffix.lower())
            if lang:
                langs.add(lang)
    return langs


def _target_languages(entries: list[Entry]) -> set[str]:
    return _entry_languages(entries)


def _decoy_languages(entries: list[Entry]) -> set[str]:
    """Languages that have at least one decoy (`is_vulnerable: false`) in this key -- the only ones a
    run over this target can actually test: with no known-safe trap in a language, "no decoy hit" for
    it is vacuous."""
    return _entry_languages([e for e in entries if not e.is_vulnerable])


def _decoy_language_families(entries: list[Entry]) -> set[tuple[str, str]]:
    """(language, category family) of every decoy location in this key."""
    pairs: set[tuple[str, str]] = set()
    for e in entries:
        if e.is_vulnerable:
            continue
        for f, _ in e.locations():
            lang = _EXT_TO_LANG.get(Path(f).suffix.lower())
            if lang:
                pairs.add((lang, family_name(e.category)))
    return pairs


def _rule_metadata_category(rule_yaml: str) -> str | None:
    try:
        doc = yaml.safe_load(rule_yaml)
    except yaml.YAMLError:
        return None
    rules = doc.get("rules") if isinstance(doc, dict) else None
    if not isinstance(rules, list) or not rules or not isinstance(rules[0], dict):
        return None
    meta = rules[0].get("metadata")
    category = meta.get("category") if isinstance(meta, dict) else None
    return category.strip() if isinstance(category, str) and category.strip() else None


def _rule_languages(rule_yaml: str) -> tuple[list[str] | None, str]:
    try:
        doc = yaml.safe_load(rule_yaml)
    except yaml.YAMLError:
        return None, "invalid rule YAML"
    rules = doc.get("rules") if isinstance(doc, dict) else None
    if not isinstance(rules, list) or not rules or not all(isinstance(r, dict) for r in rules):
        return None, "rule YAML has no 'rules' list"
    langs: list[str] = []
    for r in rules:
        for lang in r.get("languages") or []:
            if isinstance(lang, str) and lang.lower() not in langs:
                langs.append(lang.lower())
    if not langs:
        return None, "rule declares no languages"
    return langs, ""


def _classify(finding: dict, vulns: list[Entry], decoys: list[Entry]) -> tuple[str, list[str]]:
    exact = [d.id for d in decoys if matches(finding, d, slack=0, require_category=False)]
    if exact:
        return "decoy", exact
    hit_v = [v.id for v in vulns if matches(finding, v, slack=SLACK)]
    if hit_v:
        return "vuln", hit_v
    near = [d.id for d in decoys if matches(finding, d, slack=SLACK, require_category=False)]
    if near:
        return "decoy", near
    return "unmatched", []


def _scan(binary: Path, rule_yaml: str, root: Path, runner: Runner) -> tuple[list[dict] | None, str]:
    """Runs the one rule over `root`; (findings, "") or (None, why it failed). Temp files are removed."""
    with tempfile.TemporaryDirectory(prefix="sastrike-rulegate-") as tmp:
        rule_path = Path(tmp) / "rule.yaml"
        rule_path.write_text(rule_yaml, encoding="utf-8")
        out = Path(tmp) / "out.sarif"
        cmd = [
            str(binary), "scan", "--sarif", "--disable-version-check", "--no-git-ignore",
            "--x-ignore-semgrepignore-files", "--timeout=120", "--config", str(rule_path),
            f"--output={out}", str(root),
        ]
        try:
            proc = runner(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT_S, check=False, cwd=tmp)
        except subprocess.TimeoutExpired:
            return None, f"opengrep timed out after {SCAN_TIMEOUT_S}s"
        except OSError as exc:
            return None, f"opengrep error: could not run ({exc})"
        # Same semantics as the scan adapter: 0/1 are normal completions, anything else is a failure.
        if proc.returncode not in (0, 1):
            tail = " ".join(((proc.stderr or proc.stdout or "")).strip().splitlines()[-2:])[:200]
            return None, f"opengrep error (exit {proc.returncode}){': ' + tail if tail else ''}"
        try:
            doc = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = None
        if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
            return None, "opengrep produced no readable SARIF output"
        return import_sarif(out, target_root=root, engine="opengrep"), ""


def test_rule(
    rule_yaml: str, *, binary: Path | None, runner: Runner | None = None, category: str | None = None,
) -> GateResult:
    """Free pre-activation test of one candidate rule. `passed` is True only if it was actually run on
    at least one covering target, hit no decoy, and every declared language met a tested decoy of the
    rule's own category family (`category`, else the rule's `metadata.category`)."""
    if binary is None:
        return GateResult(passed=False, reason=NOT_INSTALLED)
    langs, why = _rule_languages(rule_yaml)
    if langs is None:
        return GateResult(passed=False, reason=why)
    wanted = {_LANG_ALIASES.get(lang, lang) for lang in langs}
    run = runner or subprocess.run

    tested: list[str] = []
    skipped: list[str] = []
    decoy_langs_tested: set[str] = set()
    decoy_lang_families_tested: set[tuple[str, str]] = set()
    decoy_hits: list[str] = []
    vuln_hits: list[str] = []
    unmatched = 0
    covered = False

    for name, key_dir in ANSWER_KEY_TARGETS.items():
        gt = key_dir / "GROUND-TRUTH.yaml"
        if not gt.is_file():
            continue
        entries = load_ground_truth(gt)
        if not (_target_languages(entries) & wanted):
            continue
        covered = True
        root = code_root(name)
        if root is None:
            skipped.append(name)
            continue
        findings, err = _scan(binary, rule_yaml, root.resolve(), run)
        if findings is None:
            return GateResult(
                passed=False, reason=f"{name}: {err}", decoy_hits=decoy_hits, vuln_hits=vuln_hits,
                unmatched=unmatched, targets_tested=tested, targets_skipped=skipped,
            )
        tested.append(name)
        decoy_langs_tested |= _decoy_languages(entries)
        decoy_lang_families_tested |= _decoy_language_families(entries)
        vulns = [e for e in entries if e.is_vulnerable]
        decoys = [e for e in entries if not e.is_vulnerable]
        for f in findings:
            kind, ids = _classify(f, vulns, decoys)
            if kind == "decoy":
                decoy_hits += [i for i in ids if i not in decoy_hits]
            elif kind == "vuln":
                vuln_hits += [i for i in ids if i not in vuln_hits]
            else:
                unmatched += 1

    common: dict[str, Any] = {
        "decoy_hits": decoy_hits, "vuln_hits": vuln_hits, "unmatched": unmatched,
        "targets_tested": tested, "targets_skipped": skipped,
    }
    if not covered:
        return GateResult(passed=False, reason=f"no answer key covers {', '.join(langs)}" + _NO_KEY_HINT, **common)
    if not tested:
        return GateResult(
            passed=False,
            reason=f"answer-key code not on this machine ({', '.join(skipped)}) — cannot test",
            **common,
        )
    skipped_note = f"; skipped (code absent): {', '.join(skipped)}" if skipped else ""
    found = f"{len(vuln_hits)} known vulns found{': ' + ', '.join(vuln_hits) if vuln_hits else ''}"
    detail = f"tested on {', '.join(tested)}; {found}; {unmatched} unmatched finding(s){skipped_note}"
    if decoy_hits:
        return GateResult(
            passed=False, reason=f"hit decoy {', '.join(decoy_hits)} (a known-safe spot) — {detail}", **common,
        )
    # Every language the rule declares must have been run against at least one known-safe trap: a
    # language only exercised on keys with zero decoys for it (e.g. a TypeScript-only key without decoys) would
    # "pass" without the test proving anything about it.
    untestable = [lang for lang in langs if _LANG_ALIASES.get(lang, lang) not in decoy_langs_tested]
    if untestable:
        return GateResult(
            passed=False,
            reason=f"cannot test {', '.join(untestable)}: no answer key with decoys for it — {detail}",
            **common,
        )
    rule_category = category or _rule_metadata_category(rule_yaml)
    if not rule_category:
        return GateResult(
            passed=False,
            reason=f"rule has no category — cannot check it against same-category decoys — {detail}",
            **common,
        )
    family = family_name(rule_category)
    no_same_family = [
        lang for lang in langs if (_LANG_ALIASES.get(lang, lang), family) not in decoy_lang_families_tested
    ]
    if no_same_family:
        return GateResult(
            passed=False,
            reason=(
                f"cannot test {rule_category} in {', '.join(no_same_family)}: no answer key with a "
                f"same-category decoy for it — {detail}"
            ),
            **common,
        )
    return GateResult(passed=True, reason=f"no decoy hits ({family} decoys covered) — {detail}", **common)


# Not a pytest test despite the name.
test_rule.__test__ = False  # type: ignore[attr-defined]
