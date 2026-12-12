"""`bandit` scanner adapter. Runs the Bandit static analyzer (MIT, pip: `bandit`, added under the
`engines` dependency group) over the files in scope and converts its JSON report into `Finding` rows.

Invoked as `<python> -m bandit -f json -q -r <files...>` (equivalent to `uv run bandit ...` inside this
project's venv, but avoids depending on `uv` being on PATH inside the subprocess environment) in chunks
so the argv stays well under OS limits on large targets.
"""

from __future__ import annotations

import json
import subprocess
import sys
import uuid
from pathlib import Path, PurePosixPath
from typing import ClassVar

from sastrike.contracts.finding import Confidence, Finding, Location, Severity, compute_fingerprints
from sastrike.contracts.index import Language
from sastrike.engine.base import (
    EngineContext,
    EngineResult,
    communicate_or_kill,
    failed_run,
    finish_run,
    select_files,
    spawn_in_session,
    started_run,
)
from sastrike.redaction.snippets import SnippetSource, sha256_text

_SEVERITY = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
_CONFIDENCE = {"HIGH": Confidence.HIGH, "MEDIUM": Confidence.MEDIUM, "LOW": Confidence.LOW}

# Bandit test ids -> normalized category (https://bandit.readthedocs.io/en/latest/plugins/index.html).
# Specific ids override the coarse first-two-chars bucket.
_CATEGORY_OVERRIDES: dict[str, str] = {
    "B102": "eval",
    "B307": "eval",
    "B301": "deserialize",
    "B302": "deserialize",
    "B403": "deserialize",
    "B404": "shell",
    "B603": "shell",
    "B604": "shell",
    "B605": "shell",
    "B606": "shell",
    "B607": "shell",
    "B609": "shell",
    "B608": "sqli",
    "B610": "sqli",
    "B611": "sqli",
    "B701": "template",
    "B702": "template",
    "B703": "raw_html",
    "B105": "secret",
    "B106": "secret",
    "B107": "secret",
    "B108": "path",
    "B303": "crypto",
    "B304": "crypto",
    "B305": "crypto",
    "B324": "crypto",
    "B413": "crypto",
    "B310": "ssrf",
    "B321": "ssrf",
}
_CATEGORY_BY_PREFIX = {
    "B1": "misc",
    "B2": "backdoor",
    "B3": "crypto",
    "B4": "injection",
    "B5": "crypto",
    "B6": "injection",
    "B7": "xss",
}

_CHUNK_SIZE = 400


def _category_for(test_id: str) -> str:
    return _CATEGORY_OVERRIDES.get(test_id) or _CATEGORY_BY_PREFIX.get(test_id[:2], "other")


def _bandit_cmd() -> list[str]:
    # Prefer the venv's own `bandit` console script (same thing `uv run bandit` resolves to, and its
    # `--version` output is cleaner: "bandit 1.9.4" vs. "__main__.py 1.9.4" from `-m`); fall back to
    # `python -m bandit` if the script isn't on disk for some reason (e.g. a non-standard install).
    candidate = Path(sys.executable).with_name("bandit")
    if candidate.exists():
        return [str(candidate)]
    return [sys.executable, "-m", "bandit"]


class BanditScanner:
    """`bandit` — scanner role. Requires the `engines` uv dependency group to be synced."""

    name = "bandit"
    role = "scanner"
    languages: ClassVar[set[Language]] = {Language.PYTHON}
    stacks: ClassVar[set | None] = None

    def available(self) -> tuple[bool, str]:
        try:
            out = subprocess.run([*_bandit_cmd(), "--version"], capture_output=True, text=True, timeout=15, check=False)
            text = (out.stdout or out.stderr or "").strip()
            if out.returncode != 0 and not text:
                return False, f"bandit --version exited {out.returncode}"
            first_line = next((line for line in text.splitlines() if line.strip()), "bandit")
            return True, first_line.strip()
        except FileNotFoundError:
            return False, "bandit not installed (uv sync --group engines)"
        except (OSError, subprocess.SubprocessError) as exc:  # never raise out of available()
            return False, f"bandit unavailable: {exc}"

    async def run(self, ctx: EngineContext) -> EngineResult:
        files = select_files(ctx.files, self.languages, self.stacks)
        started = started_run(self.name, None, len(files))
        if not files:
            return EngineResult(run=finish_run(started, exit_code=0, findings=0))

        ok, version_or_reason = self.available()
        if not ok:
            return EngineResult(run=failed_run(self.name, None, len(files), version_or_reason))
        version = version_or_reason

        ctx.out_dir.mkdir(parents=True, exist_ok=True)
        timeout_s = float(ctx.config.get("timeout_s", 300))
        findings: list[Finding] = []
        snippets = SnippetSource.for_context(ctx)
        raw_outputs: list[str] = []
        last_exit_code = 0
        errors: list[str] = []

        for chunk_idx in range(0, len(files), _CHUNK_SIZE):
            chunk = files[chunk_idx : chunk_idx + _CHUNK_SIZE]
            abs_paths = [str((ctx.target_root / f.path).resolve()) for f in chunk]
            cmd = [*_bandit_cmd(), "-f", "json", "-q", "-r", *abs_paths]
            out_path = ctx.out_dir / f"bandit.{chunk_idx // _CHUNK_SIZE}.json"
            try:
                proc = await spawn_in_session(*cmd, cwd=str(ctx.target_root))
                stdout, stderr = await communicate_or_kill(proc, timeout_s)
            except TimeoutError:
                errors.append(f"chunk {chunk_idx}: timed out after {timeout_s}s")
                continue
            except OSError as exc:
                errors.append(f"chunk {chunk_idx}: {exc}")
                continue

            last_exit_code = proc.returncode if proc.returncode is not None else last_exit_code
            out_path.write_bytes(stdout)
            try:
                raw_outputs.append(str(out_path.relative_to(ctx.run_dir)))
            except ValueError:
                raw_outputs.append(str(out_path))

            try:
                payload = json.loads(stdout.decode("utf-8", errors="replace") or "{}")
            except json.JSONDecodeError:
                errors.append(f"chunk {chunk_idx}: bad JSON ({stderr.decode('utf-8', 'replace')[:200]})")
                continue

            for item in payload.get("results", []):
                f = self._to_finding(item, ctx, snippets)
                if f is not None:
                    findings.append(f)

        error = "; ".join(errors) if errors else None
        run = finish_run(started, exit_code=last_exit_code, findings=len(findings), output_path=raw_outputs[0] if raw_outputs else None, error=error)
        run = run.model_copy(update={"version": version})
        return EngineResult(run=run, findings=findings)

    def _to_finding(self, item: dict, ctx: EngineContext, snippets: SnippetSource) -> Finding | None:
        try:
            abs_path = Path(item["filename"]).resolve()
            rel_path = PurePosixPath(abs_path.relative_to(ctx.target_root.resolve()).as_posix()).as_posix()
        except (KeyError, ValueError):
            return None

        test_id = item.get("test_id", "B000")
        line_number = int(item.get("line_number", 1)) or 1
        severity = _SEVERITY.get(str(item.get("issue_severity", "")).upper(), Severity.MEDIUM)
        confidence = _CONFIDENCE.get(str(item.get("issue_confidence", "")).upper(), Confidence.MEDIUM)
        category = _category_for(test_id)
        cwe_id = (item.get("issue_cwe") or {}).get("id")
        cwe = f"CWE-{cwe_id}" if cwe_id else None
        title = (item.get("test_name") or test_id)[:200]
        description = item.get("issue_text") or title

        # Bandit read the ORIGINAL file (B105/B106 fire exactly on secret lines): the stored snippet is the
        # same line from the redacted view; the original survives only as a hash.
        original = self._physical_line(ctx.target_root / rel_path, line_number, item.get("code", ""))
        snippet = snippets.line(rel_path, line_number).strip()[:1000]
        end_line = None
        line_range = item.get("line_range") or []
        if line_range:
            end_line = int(line_range[-1])

        location = Location(path=rel_path, start_line=line_number, end_line=end_line)
        # `snippet` IS the real line from the redacted view. index/builder.py re-applies the recipe last,
        # adding the index's enclosing symbol.
        fp, fp_loc = compute_fingerprints(
            category=category, cwe=cwe, path=rel_path, start_line=line_number, rule_id=test_id, real_line=snippet
        )

        return Finding(
            id=str(uuid.uuid4()),
            fingerprint=fp,
            fingerprint_loc=fp_loc,
            engine="bandit",
            rule_id=test_id,
            category=category,
            title=title,
            description=description,
            cwe=cwe,
            severity=severity,
            confidence=confidence,
            location=location,
            snippet=snippet[:4000],
            run_id=ctx.run_id,
            extra={
                # `code` is raw original source (several lines around the hit): never stored.
                "bandit": {k: v for k, v in item.items() if k != "code"},
                "view": snippets.view(rel_path),
                "original_snippet_sha256": sha256_text(original),
            },
        )

    @staticmethod
    def _physical_line(path: Path, line_number: int, fallback_code: str) -> str:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            if 1 <= line_number <= len(lines):
                return lines[line_number - 1].strip()[:1000]
        except OSError:
            pass
        for line in fallback_code.splitlines():
            stripped = line.strip()
            if stripped and stripped[0].isdigit():
                # bandit's "code" field is "<lineno>\t<text>" or "<lineno>    text"
                parts = stripped.split(None, 1)
                if len(parts) == 2:
                    return parts[1].strip()[:1000]
        return fallback_code.strip()[:1000]
