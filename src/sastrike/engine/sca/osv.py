"""osv-scanner SCA adapter. Finds lockfiles/manifests itself (doesn't care about `Language`), runs
`osv-scanner scan source -r --format sarif`, and turns the result into Findings tagged `engine=sca`,
`category='dependency'`.

Privacy note (surfaced to the log, the CLI and each finding's `extra`): unless `--offline` is used,
osv-scanner sends the package names/versions it finds in your lockfiles to api.osv.dev to check them
against the OSV database. This is the one thing in `sastrike index` that leaves the machine — everything
else (opengrep, the indexers) is fully local. Controlled by `config/engines.yaml`'s `sca.osv.offline`.
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import ClassVar

from sastrike.contracts.finding import Engine
from sastrike.contracts.index import Language, Stack
from sastrike.engine.base import (
    EngineContext,
    EngineResult,
    finish_run,
    secret_file_patterns,
    started_run,
)
from sastrike.engine.sarif import parse_sarif
from sastrike.index.fingerprint import finalize_fingerprint
from sastrike.logging import get_logger
from sastrike.redaction.snippets import SnippetSource
from sastrike.target.analysis_set import secret_file_spec

log = get_logger(__name__)

OSV_NETWORK_NOTE = (
    "package names and versions (from lockfiles/manifests) are sent to api.osv.dev unless "
    "sca.osv.offline is set — nothing else about your code leaves the machine for this check."
)

_EXACT_MANIFEST_NAMES = {
    "composer.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Pipfile.lock",
    "poetry.lock",
    "pyproject.toml",
    "go.sum",
}
_REQUIREMENTS_RE = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)
_EXCLUDED_DIR_NAMES = {"vendor", "node_modules"}

_MESSAGE_RE = re.compile(r"Package '([^@']+)@([^']*)' is vulnerable to '([^']+)'(?: \(also known as (?P<aka>.*)\))?\.?")
_AKA_ID_RE = re.compile(r"'([^']+)'")
_FIXED_TABLE_RE = re.compile(
    r"###\s*Fixed Versions\s*\n\n\|[^\n]*\|\s*\n\|[- :\|]*\|\s*\n((?:\|.*\|\s*\n?)+)", re.MULTILINE
)


def _find_manifest_files(target_root: Path, secret_files: list[str] | None = None) -> list[Path]:
    secret_spec = secret_file_spec(secret_files or [])
    found: list[Path] = []
    for p in target_root.rglob("*"):
        try:
            if not p.is_file():
                continue
            rel = p.relative_to(target_root)
            rel_parts = rel.parts
        except (OSError, ValueError):
            continue
        if any(part in _EXCLUDED_DIR_NAMES for part in rel_parts[:-1]):
            continue
        if secret_spec is not None and secret_spec.match_file(rel.as_posix()):
            continue
        name = p.name
        if name in _EXACT_MANIFEST_NAMES or _REQUIREMENTS_RE.match(name):
            found.append(p)
    return found


def _osv_version() -> str | None:
    try:
        result = subprocess.run(["osv-scanner", "--version"], capture_output=True, text=True, timeout=15, check=False)
        text = (result.stdout or result.stderr).strip()
        return text.splitlines()[0] if text else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _extract_fixed_versions(help_text: str, package: str) -> list[str]:
    m = _FIXED_TABLE_RE.search(help_text or "")
    if not m:
        return []
    versions: set[str] = set()
    for line in m.group(1).splitlines():
        cols = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cols) < 3:
            continue
        _vuln_id, pkg, fixed = cols[0], cols[1], cols[2]
        if pkg != package:
            continue
        for v in fixed.split(","):
            v = v.strip()
            if v:
                versions.add(v)
    return sorted(versions)


def _augment_findings_with_package_info(sarif_path: Path, findings: list) -> None:
    """parse_sarif() already gives us correct severity (from `security-severity`) and location; this
    fills in the SCA-specific fields the generic SARIF importer can't know about: package/version,
    the advisory id list, fixed versions, and the 'dependency' category Sastrike always uses for SCA."""
    try:
        doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    rules_by_id: dict[str, dict] = {}
    for run_obj in doc.get("runs") or []:
        for rule in (run_obj.get("tool", {}).get("driver", {}) or {}).get("rules") or []:
            if rule.get("id"):
                rules_by_id[rule["id"]] = rule

    results: list[dict] = []
    for run_obj in doc.get("runs") or []:
        results.extend(run_obj.get("results") or [])

    # parse_sarif() iterates runs/results in the same order and emits exactly one Finding per result
    # that has a location (osv-scanner always sets one), so positional zip is safe; if it ever isn't,
    # we just skip the augmentation for the misaligned tail rather than mis-attribute data.
    for finding, result in zip(findings, results, strict=False):
        rule = rules_by_id.get(result.get("ruleId", ""), {})
        msg = (result.get("message") or {}).get("text", "")
        m = _MESSAGE_RE.search(msg)
        package = version = None
        advisory_ids = [result.get("ruleId")] if result.get("ruleId") else []
        if m:
            package, version = m.group(1), m.group(2)
            aka = m.group("aka") or ""
            advisory_ids += [i for i in _AKA_ID_RE.findall(aka) if i not in advisory_ids]
        advisory_ids += [i for i in rule.get("deprecatedIds", []) if i not in advisory_ids]

        short = (rule.get("shortDescription") or {}).get("text", "") or msg
        primary_id = advisory_ids[0] if advisory_ids else result.get("ruleId", "")
        summary = short
        if primary_id and summary.startswith(primary_id + ":"):
            summary = summary[len(primary_id) + 1 :].strip()

        fixed_versions = _extract_fixed_versions((rule.get("help") or {}).get("markdown", ""), package or "")

        title = f"{package}@{version}: {primary_id} {summary}".strip()
        finding.category = "dependency"
        finding.cwe = None
        finding.owasp_2021 = None
        finding.title = title[:200]
        finding.extra = {
            **finding.extra,
            "package": package,
            "version": version,
            "advisory_ids": advisory_ids,
            "fixed_versions": fixed_versions,
            "network_note": OSV_NETWORK_NOTE,
        }



def build_command(binary: str, out_path: Path, target_root: Path, *, secret_files: list[str], offline: bool) -> list[str]:
    """The osv-scanner command line.

    `--no-ignore`: osv-scanner obeys .gitignore files, including one in a folder ABOVE the target. A
    project unpacked into Sastrike's own `targets/` folder (which Sastrike's .gitignore ignores) was
    skipped whole, and the scan reported no dependencies at all. What to leave out is decided here,
    by the explicit excludes below, not by whichever .gitignore happens to apply."""
    cmd = [binary, "scan", "source", "-r", "--no-ignore", "--format", "sarif", "--output-file", str(out_path)]
    for name in _EXCLUDED_DIR_NAMES:
        cmd += ["--experimental-exclude", f"g:**/{name}/**"]
    for pattern in secret_files:
        cmd += ["--experimental-exclude", f"g:{pattern}"]
    if offline:
        cmd += ["--offline", "--offline-vulnerabilities"]
    cmd.append(str(target_root))
    return cmd

class OsvAdapter:
    name = "sca"
    role = "sca"
    # doesn't filter by language; it finds its own manifests. ClassVar avoids ruff's shared-mutable-
    # default warning — every instance intentionally shares this one immutable-in-practice set.
    languages: ClassVar[set[Language]] = set(Language)
    stacks: set[Stack] | None = None

    def available(self) -> tuple[bool, str]:
        path = shutil.which("osv-scanner")
        if not path:
            return False, "osv-scanner not found on PATH (brew install osv-scanner)"
        version = _osv_version() or "unknown"
        return True, version

    async def run(self, ctx: EngineContext) -> EngineResult:
        stack = ctx.stacks[0].stack if ctx.stacks else None
        osv_cfg = ctx.config.get("osv", {}) if isinstance(ctx.config.get("osv"), dict) else {}
        if ctx.config.get("enabled", True) is False or osv_cfg.get("enabled", True) is False:
            run = started_run(self.name, stack, 0)
            run = finish_run(run, exit_code=0, findings=0, error="disabled by config")
            return EngineResult(run=run)

        secret_files = secret_file_patterns(ctx)
        manifests = _find_manifest_files(ctx.target_root, secret_files)
        if not manifests:
            run = started_run(self.name, stack, 0)
            has_pkg = (ctx.target_root / "package.json").exists() or (ctx.target_root / "composer.json").exists()
            note = (
                "no lockfile found (package.json/composer.json present but no package-lock.json / yarn.lock / "
                "composer.lock) — SCA needs a lockfile to know resolved versions; commit one or run the package "
                "manager once"
                if has_pkg
                else "no dependency manifests or lockfiles found"
            )
            run = finish_run(run, exit_code=0, findings=0, output_path=None, error=note)
            return EngineResult(run=run)

        path = shutil.which("osv-scanner")
        if not path:
            run = started_run(self.name, stack, len(manifests))
            run = finish_run(run, exit_code=None, findings=0, error="osv-scanner not found on PATH")
            return EngineResult(run=run)

        offline = bool(osv_cfg.get("offline", False))
        log.info("sca.osv.network_note", note=OSV_NETWORK_NOTE, offline=offline, manifests=len(manifests))

        ctx.out_dir.mkdir(parents=True, exist_ok=True)
        out_path = ctx.out_dir / "osv.sarif"
        timeout_s = int(ctx.config.get("timeout_s", 900))

        cmd = build_command(path, out_path, ctx.target_root, secret_files=secret_files, offline=offline)

        version = _osv_version()
        run = started_run(self.name, stack, len(manifests), version=version)

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            try:
                _stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_s + 30)
                exit_code = proc.returncode
            except TimeoutError:
                proc.kill()
                await proc.wait()
                run = finish_run(run, exit_code=None, findings=0, error=f"osv-scanner timed out after {timeout_s}s")
                return EngineResult(run=run)
        except OSError as exc:
            run = finish_run(run, exit_code=None, findings=0, error=f"failed to launch osv-scanner: {exc}")
            return EngineResult(run=run)

        # osv-scanner exits 1 when vulnerabilities are found — not an error, matching semgrep/opengrep
        # convention (verified against osv-scanner 2.6.0). 127/128/etc are real failures.
        if exit_code not in (0, 1):
            err_tail = (stderr or b"").decode(errors="replace")[-2000:]
            run = finish_run(run, exit_code=exit_code, findings=0, error=f"osv-scanner exit {exit_code}: {err_tail}")
            return EngineResult(run=run)

        if not out_path.exists():
            run = finish_run(run, exit_code=exit_code, findings=0, error="osv-scanner produced no SARIF output")
            return EngineResult(run=run)

        snippets = SnippetSource.for_context(ctx)
        findings, flows, taint_nodes, edges = parse_sarif(
            out_path, engine=Engine.SCA, target_root=ctx.target_root, run_id=ctx.run_id, stack=stack,
            snippet_source=snippets,
        )
        # Per-lockfile, not per-run: one osv-scanner invocation covers every manifest in the repo,
        # so `stack` above is at best one of several. Every osv result sits on line 1 of its own
        # lockfile, and the analysis set already knows that lockfile's stack (composer.lock -> php,
        # package-lock.json -> js-*, requirements*.txt -> python, …) — look it up by path instead of
        # tagging every advisory in every lockfile with whichever stack the run happened to record.
        stack_by_path = {e.path: e.stack for e in ctx.aset.entries}
        for finding in findings:
            finding.stack = stack_by_path.get(finding.location.path, finding.stack)
        _augment_findings_with_package_info(out_path, findings)
        # Applied last: the category/CWE above were just rewritten and the advisory id + package are
        # only known now — every osv result sits on line 1 of its lockfile, so without them all advisories
        # in one lockfile would share one identity.
        findings = [finalize_fingerprint(f, snippets=snippets) for f in findings]

        rel_out = str(out_path.relative_to(ctx.run_dir)) if out_path.is_relative_to(ctx.run_dir) else str(out_path)
        run = finish_run(run, exit_code=exit_code, findings=len(findings), output_path=rel_out)
        return EngineResult(run=run, findings=findings, taint_nodes=taint_nodes, edges=edges, flows=flows)
