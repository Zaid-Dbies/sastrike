"""Finding schema v1 and the stable fingerprint.

One schema for: engine findings (Opengrep/Psalm/Bandit/...), AI findings, secrets-redactor findings,
SCA findings, Auditor verdicts, the dashboard, SARIF export, the eval harness and the KB.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal, Self

from pydantic import BaseModel, Field, field_validator

from sastrike.eval.families import family_name


class Engine(StrEnum):
    """Who produced the finding. `sastrike eval` benchmarks AI vs each of these."""

    AI_SAST = "ai-sast"
    AUDITOR = "auditor"
    SECRETS = "secrets"  # the redaction pre-pass, reporting hardcoded secrets (CWE-798)
    LARAVEL = "laravel"  # Sastrike's own Laravel semantics layer (routes/models/middleware heuristics)
    INDEX_HEURISTIC = "index-heuristic"  # Sastrike's own code-index heuristics (intra-function source→sink joins)
    OPENGREP = "opengrep"
    PSALM = "psalm"
    PHPSTAN = "phpstan"
    PROGPILOT = "progpilot"
    BANDIT = "bandit"
    PYSA = "pysa"
    TSAPI = "tsapi"  # our own TS-compiler-API sidecar dataflow
    SCA = "sca"  # composer audit / npm audit / pip-audit / osv-scanner / trivy
    ZAP = "zap"
    NUCLEI = "nuclei"
    PT = "pt"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(StrEnum):
    """Lifecycle. Transitions are enforced in orchestrator/state.py, not here."""

    CANDIDATE = "candidate"  # emitted by an engine or agent, not yet validated
    VALIDATED = "validated"  # anti-hallucination validator: file:line exists AND snippet matches
    UNVERIFIED = "unverified"  # validator could not confirm (e.g. snippet mismatch) — shown flagged, never as real
    DROPPED = "dropped"  # validator hard-fail (file/line does not exist) — never reported
    APPROVED = "approved"  # human accepted at the Auditor checkpoint
    REJECTED = "rejected"  # human / Auditor marked false positive
    CONFIRMED_DYNAMIC = "confirmed-dynamic"  # live-verify evidence against staging
    FALSE_POSITIVE_DYNAMIC = "false-positive-dynamic"


class LifecycleStatus(StrEnum):
    """Remediation lifecycle — orthogonal to FindingStatus (which is about *truth*). Managed by humans /
    the KB across runs; a finding's identity across runs is its fingerprint."""

    OPEN = "open"
    TRIAGED = "triaged"
    IN_REMEDIATION = "in_remediation"
    FIXED = "fixed"
    REVERIFIED = "reverified"
    CLOSED = "closed"
    REOPENED = "reopened"


class Location(BaseModel):
    """A position in the ORIGINAL target tree. Paths are relative to the target root, POSIX separators."""

    path: str = Field(description="Relative POSIX path from target root")
    start_line: int = Field(ge=1)
    end_line: int | None = Field(default=None, ge=1)
    start_col: int | None = Field(default=None, ge=1)
    end_col: int | None = Field(default=None, ge=1)
    symbol: str | None = Field(default=None, description="Enclosing function/method/class if known")

    @field_validator("path")
    @classmethod
    def _posix_relative(cls, v: str) -> str:
        if v.startswith(("/", "..")) or "\\" in v:
            raise ValueError("path must be relative, POSIX, inside target")
        return v


class FlowStep(BaseModel):
    """One hop of a source→sink path. kind tells the Auditor/dashboard what it is looking at."""

    kind: Literal["source", "propagator", "sanitizer", "sink", "call", "return"]
    location: Location
    snippet: str = Field(max_length=2000)
    note: str | None = None


class CVSS31(BaseModel):
    vector: str = Field(pattern=r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]")
    base_score: float = Field(ge=0.0, le=10.0)


class Finding(BaseModel):
    """THE finding. Reused everywhere; never redefine a partial copy."""

    schema_version: Literal["1"] = "1"
    id: str = Field(description="ULID/uuid per emission; fingerprint is the stable identity")
    fingerprint: str = Field(description="Stable identity across runs: sha256 hex (see compute_fingerprints)")
    fingerprint_loc: str = Field(description="Fingerprint including line — for SARIF partialFingerprints")

    engine: Engine
    rule_id: str = Field(description="Engine rule id, e.g. 'php.lang.security.injection.tainted-sql'")
    category: str = Field(description="Normalized category, e.g. 'sqli', 'xss', 'idor', 'secret'")
    title: str = Field(max_length=200)
    description: str = Field(description="Plain-English explanation; humanized by the Report agent")

    cwe: str | None = Field(default=None, pattern=r"^CWE-\d+$")
    owasp_2021: str | None = Field(default=None, pattern=r"^A(0[1-9]|10):2021$")
    cvss: CVSS31 | None = None
    severity: Severity
    confidence: Confidence

    location: Location
    snippet: str = Field(max_length=4000, description="Exact text at location, as the emitter saw it (redacted view for AI)")
    flow: list[FlowStep] = Field(default_factory=list)

    status: FindingStatus = FindingStatus.CANDIDATE
    validation_note: str | None = Field(default=None, description="Why the validator set status")
    corroborated_by: list[Engine] = Field(default_factory=list, description="Other engines that hit the same root cause")
    duplicate_of: str | None = Field(default=None, description="fingerprint of the canonical finding, if merged")

    # Lifecycle (cross-run; keyed by fingerprint). Empty on first emission; the KB/report layer fills them.
    lifecycle_status: LifecycleStatus = LifecycleStatus.OPEN
    owner: str | None = Field(default=None, description="Person/team responsible for remediation")
    first_seen: datetime | None = Field(default=None, description="First run that reported this fingerprint")
    last_seen: datetime | None = Field(default=None, description="Most recent run that reported it")
    fixed_in: str | None = Field(default=None, description="Commit/tag/version where it was fixed")
    reverify_at: datetime | None = Field(default=None, description="When to re-check a fixed finding")

    run_id: str
    agent: str | None = Field(default=None, description="Agent name that emitted it, if AI")
    stack: str | None = Field(default=None, description="e.g. 'php-laravel', 'js-react', 'python'")
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    extra: dict = Field(default_factory=dict, description="Engine-specific raw payload; never load-bearing")


# ---------------------------------------------------------------- fingerprints
_WS = re.compile(r"\s+")
_REDACTED = re.compile(r"<REDACTED:([a-z0-9_]+):[0-9a-f]+>")


def normalize_snippet(snippet: str) -> str:
    """Whitespace-collapsed, redaction-hash-stripped code. Identifier case is preserved."""
    s = _REDACTED.sub(r"<REDACTED:\1>", snippet)
    return _WS.sub(" ", s).strip()


FINGERPRINT_RECIPE = "2"  # version of the recipe in compute_fingerprints(); bump when it changes

LINE_SOURCE_REDACTED = "redacted"  # the real line, read from the redacted view
LINE_SOURCE_SNIPPET = "snippet"  # no redacted view available (unit tests, bare parsers): emitter's snippet
LINE_SOURCE_LINE_NUMBER = "line-number"  # no line text at all (file outside the analysis set, blank line)


class Fingerprints(tuple):
    """`(fingerprint, fingerprint_loc)` — still unpacks as a 2-tuple — plus `line_source`, which says
    what stood in for the code line: 'redacted' (the real line), 'snippet' (fallback) or 'line-number'."""

    line_source: str

    def __new__(cls, fp: str, fp_loc: str, line_source: str) -> Self:
        obj = super().__new__(cls, (fp, fp_loc))
        obj.line_source = line_source
        return obj


def compute_fingerprints(
    *,
    category: str,
    cwe: str | None,
    path: str,
    start_line: int,
    rule_id: str | None = None,
    advisory_id: str | None = None,
    package: str | None = None,
    real_line: str | None = None,
    symbol: str | None = None,
    snippet: str | None = None,
) -> Fingerprints:
    """THE fingerprint recipe. Call it once, last — after category/CWE/severity are final.

    fingerprint     = sha256(recipe | family_name(category) | path | code line | symbol [| advisory | package])
    fingerprint_loc = sha256(fingerprint | start_line)

    - category → `eval.families.family_name`, so engines/models that spell the same defect differently
      ('command-injection', 'shell', 'code-injection') collapse.
    - code line: `normalize_snippet(real_line)` — the real line at `start_line` from the REDACTED view.
      Only when no redacted view exists at all (real_line=None) does the emitter's `snippet` stand in; if
      neither gives any text, the line number is used so distinct findings never collapse by accident.
      `Fingerprints.line_source` records which was used.
    - symbol: the index's enclosing symbol (callers must NOT pass a model-chosen symbol); "" if unknown.
    - SCA: `advisory_id` and `package` ('name@version') — two advisories on one lockfile line are two
      different findings.
    `rule_id` and `cwe` are accepted but deliberately NOT hashed: the same root cause found by Psalm,
    Opengrep, Bandit and the AI SAST must collapse to one identity (`corroborated_by` records who agreed).
    """
    del rule_id, cwe  # not part of the identity — see docstring
    if real_line is not None:
        line, source = normalize_snippet(real_line), LINE_SOURCE_REDACTED
    elif snippet is not None:
        line, source = normalize_snippet(snippet), LINE_SOURCE_SNIPPET
    else:
        line, source = "", LINE_SOURCE_LINE_NUMBER
    if not line:
        line, source = f"@line:{start_line}", LINE_SOURCE_LINE_NUMBER

    parts = [FINGERPRINT_RECIPE, family_name(category), path, line, symbol or ""]
    if advisory_id or package:
        parts += [advisory_id or "", package or ""]
    fp = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    fp_loc = hashlib.sha256(f"{fp}|{start_line}".encode()).hexdigest()
    return Fingerprints(fp, fp_loc, source)
