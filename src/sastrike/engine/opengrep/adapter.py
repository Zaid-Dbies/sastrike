"""Opengrep (semgrep-compatible OSS CLI) scanner adapter.

Runs the pinned opengrep binary (engine/opengrep/install.py) against whichever stacks are present,
with the upstream opengrep-rules + Sastrike's own `rules/sastrike/` rule sets (engine/opengrep/rules.py),
and turns the resulting SARIF file into Findings/Flows/TaintNodes/FlowEdges via engine/sarif.py.

opengrep 1.30.0 exits 0 whether or not it found anything (there is no `--error` flag passed, so a
nonzero exit here means the process itself failed, not "findings exist" — verified against a real
build; see the adapter-level docstring note in the class below for the one place this differs from the
semgrep convention some docs assume).
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

from sastrike.contracts.finding import Engine
from sastrike.contracts.index import Language, Stack
from sastrike.engine.base import (
    EngineContext,
    EngineResult,
    failed_run,
    finish_run,
    secret_file_patterns,
    select_files,
    started_run,
)
from sastrike.engine.opengrep.install import (
    InstallError,
    ensure_binary,
    ensure_rules,
    opengrep_version_string,
)
from sastrike.engine.opengrep.rules import build_config_list
from sastrike.engine.sarif import parse_sarif
from sastrike.logging import get_logger
from sastrike.redaction.snippets import SnippetSource

log = get_logger(__name__)

SASTRIKE_RULES_ROOT = Path(__file__).resolve().parents[4] / "rules" / "sastrike"

# The "five" languages opengrep is run against (blade compiles to php and shares its rule set).
_LANGUAGES: set[Language] = {Language.PHP, Language.BLADE, Language.PYTHON, Language.JAVASCRIPT, Language.TYPESCRIPT}


def _default_exclude_patterns() -> list[str]:
    """Self-contained fallback so this adapter works even if the builder hasn't (yet) threaded the
    merged analysis-set exclude patterns through `ctx.config['exclude_patterns']`."""
    try:
        from sastrike.config import load_config

        cfg, _, _ = load_config()
        return [rule.pattern for rule in cfg.analysis_set.exclude]
    except Exception:  # noqa: BLE001 - never let a config hiccup break scanning
        return ["vendor/**", "**/node_modules/**", "**/.git/**"]


def _kb_rules_root(ctx: EngineContext) -> Path | None:
    """Where adopted Research Center rules live (`<kb_dir>/rules`). An explicit `kb_rules_root` in this
    engine's config section wins; otherwise it is resolved from sastrike.yaml's `kb_dir`, the same
    self-contained fallback pattern as the exclude list. `build_config_list` only uses a stack dir under
    it when that dir holds a .yaml, so nothing adopted means no change to the scan."""
    configured = ctx.config.get("kb_rules_root")
    if configured:
        return Path(configured)
    try:
        from sastrike.config import load_config

        cfg, _, _ = load_config()
        return cfg.kb_path() / "rules"
    except Exception:  # noqa: BLE001 - never let a config hiccup break scanning
        return None


def _exclude_patterns(ctx: EngineContext) -> list[str]:
    configured = ctx.config.get("exclude_patterns")
    patterns = list(configured) if configured else _default_exclude_patterns()
    return patterns + [p for p in secret_file_patterns(ctx) if p not in patterns]



_HOME_PREFIX = re.compile(r"^(?:Users|home)\.[^.]+\.+")
_GENERIC_TITLE = re.compile(r"^(?:Opengrep|Semgrep) Finding:\s*", re.IGNORECASE)


def public_rule_id(rule_id: str, config_dirs: list[Path]) -> str:
    """The rule id without the folder path Opengrep puts in front of it.

    Opengrep builds a rule's id from the path of its file, with `/` turned into `.`, so rules kept
    under the home folder come out as `Users.<account>..sastrike.rules.opengrep-rules.<rule>`. This
    keeps the ruleset's own folder name and the rule (`opengrep-rules.<rule>`) and drops the rest."""
    for cfg_dir in config_dirs:
        cfg_dir = Path(cfg_dir)
        prefix = str(cfg_dir).lstrip("/").replace("/", ".") + "."
        if rule_id.startswith(prefix):
            return f"{cfg_dir.name}.{rule_id[len(prefix):]}"
    return _HOME_PREFIX.sub("", rule_id)


def readable_title(title: str, rule_id: str) -> str:
    """Opengrep's default title is "Opengrep Finding: <rule id>", which is the id again. Use the rule's
    own name in words instead; a title a rule author wrote is kept as it is."""
    if not _GENERIC_TITLE.match(title or ""):
        return title
    name = rule_id.rsplit(".", 1)[-1].replace("-", " ").replace("_", " ").strip()
    return (name[:1].upper() + name[1:]) if name else "Opengrep finding"


class OpengrepAdapter:
    name = "opengrep"
    role = "scanner"
    languages: set[Language] = _LANGUAGES
    stacks: set[Stack] | None = None  # any stack

    def available(self) -> tuple[bool, str]:
        try:
            binary = ensure_binary()
        except InstallError as exc:
            return False, str(exc)
        version = opengrep_version_string(binary) or "unknown"
        return True, version

    async def run(self, ctx: EngineContext) -> EngineResult:
        files = select_files(ctx.files, self.languages, self.stacks)
        stack = ctx.stacks[0].stack if ctx.stacks else None

        if not files:
            run = started_run(self.name, stack, 0)
            run = finish_run(run, exit_code=0, findings=0, output_path=None)
            return EngineResult(run=run)

        try:
            binary = ensure_binary()
        except InstallError as exc:
            log.warning("opengrep.binary_unavailable", error=str(exc))
            return EngineResult(run=failed_run(self.name, stack, len(files), str(exc)))

        rules_root = None
        try:
            rules_root = ensure_rules()
        except InstallError as exc:
            log.warning("opengrep.rules_unavailable_falling_back_to_sastrike_only", error=str(exc))

        present_languages = {f.language for f in files}
        configs = build_config_list(
            present_languages=present_languages,
            opengrep_rules_root=rules_root,
            sastrike_rules_root=SASTRIKE_RULES_ROOT,
            kb_rules_root=_kb_rules_root(ctx),
        )
        if not configs:
            run = started_run(self.name, stack, len(files), version=opengrep_version_string(binary))
            run = finish_run(run, exit_code=0, findings=0, output_path=None, error="no rule configs resolved")
            return EngineResult(run=run)

        ctx.out_dir.mkdir(parents=True, exist_ok=True)
        out_path = ctx.out_dir / "opengrep.sarif"

        timeout_s = int(ctx.config.get("timeout_s", 1800))
        jobs = int(ctx.config.get("jobs", 4))

        cmd = [
            str(binary),
            "scan",
            "--sarif",
            "--dataflow-traces",
            f"--output={out_path}",
            "--disable-version-check",
            "--no-git-ignore",
            # opengrep ships a built-in default .semgrepignore (skips dirs like "tests/" even with no
            # .semgrepignore file present). Sastrike's analysis-set exclude rules are the single source
            # of truth for what's skipped and why (see coverage.json) — an opaque second ignore list
            # would silently diverge from it, so it's disabled here (internal/unstable flag as of
            # opengrep 1.30.0 — verified manually; if a future version removes it this just becomes a
            # no-op CLI error surfaced via the adapter's normal failed_run() path).
            "--x-ignore-semgrepignore-files",
            f"--timeout={timeout_s}",
            f"--jobs={jobs}",
        ]
        for cfg_dir in configs:
            cmd += ["--config", str(cfg_dir)]
        for pattern in _exclude_patterns(ctx):
            cmd += ["--exclude", pattern]
        cmd.append(str(ctx.target_root))

        version = opengrep_version_string(binary)
        run = started_run(self.name, stack, len(files), version=version)

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, cwd=str(ctx.target_root)
            )
            try:
                _stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_s + 30)
                exit_code = proc.returncode
            except TimeoutError:
                proc.kill()
                await proc.wait()
                run = finish_run(run, exit_code=None, findings=0, error=f"opengrep timed out after {timeout_s}s")
                return EngineResult(run=run)
        except OSError as exc:
            run = finish_run(run, exit_code=None, findings=0, error=f"failed to launch opengrep: {exc}")
            return EngineResult(run=run)

        # opengrep exits 0 regardless of findings (no --error flag passed); treat 0/1 as success and
        # anything else as a real failure (the semgrep exit-code convention, applied defensively).
        if exit_code not in (0, 1):
            err_tail = (stderr or b"").decode(errors="replace")[-2000:]
            run = finish_run(run, exit_code=exit_code, findings=0, error=f"opengrep exit {exit_code}: {err_tail}")
            return EngineResult(run=run)

        if not out_path.exists():
            run = finish_run(run, exit_code=exit_code, findings=0, error="opengrep produced no SARIF output")
            return EngineResult(run=run)

        findings, flows, taint_nodes, edges = parse_sarif(
            out_path, engine=Engine.OPENGREP, target_root=ctx.target_root, run_id=ctx.run_id, stack=stack,
            snippet_source=SnippetSource.for_context(ctx),
        )
        # Per-file, not per-run: a polyglot repo has one opengrep invocation over every stack at
        # once, so `stack` above (the run's own bookkeeping field) is at best one of several — tagging
        # every finding with it mistags every file not in that one stack (e.g. 95 PHP findings as
        # 'js-react' because that stack happened to sort/detect first). The analysis set already knows
        # each file's own stack (target/analysis_set.py: longest matching root, then extension family);
        # look it up by the finding's own location instead.
        stack_by_path = {e.path: e.stack for e in ctx.aset.entries}
        for finding in findings:
            finding.stack = stack_by_path.get(finding.location.path, finding.stack)
            # Opengrep names a rule after the folder its file is in; do not carry the user's home
            # folder (and so their account name) into titles, reports and SARIF.
            finding.rule_id = public_rule_id(finding.rule_id, configs) or finding.rule_id
            finding.title = readable_title(finding.title, finding.rule_id)
        rel_out = str(out_path.relative_to(ctx.run_dir)) if out_path.is_relative_to(ctx.run_dir) else str(out_path)
        run = finish_run(run, exit_code=exit_code, findings=len(findings), output_path=rel_out)

        return EngineResult(run=run, findings=findings, taint_nodes=taint_nodes, edges=edges, flows=flows)
