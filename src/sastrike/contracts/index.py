"""Analysis-set and stack-detection contracts. The full CodeIndex (routes, sources, sinks,
flows) lives in contracts/codeindex.py; these types are its inputs."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class Language(StrEnum):
    PHP = "php"
    BLADE = "blade"
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    JSX = "jsx"
    TSX = "tsx"
    HTML = "html"
    SQL = "sql"
    YAML = "yaml"
    JSON = "json"
    ENV = "env"
    OTHER = "other"


class Stack(StrEnum):
    PHP_LARAVEL = "php-laravel"
    PHP_GENERIC = "php"
    PYTHON_DJANGO = "python-django"
    PYTHON_FLASK = "python-flask"
    PYTHON_GENERIC = "python"
    JS_REACT = "js-react"
    JS_NODE = "js-node"
    JS_GENERIC = "js"


class ExclusionReason(StrEnum):
    VENDOR = "vendor"  # vendor/, node_modules/, site-packages …
    BUILD_ARTIFACT = "build-artifact"  # dist/, build/, public/build …
    GENERATED = "generated"  # *.min.js, lock files, _ide_helper.php …
    STORAGE = "storage"  # storage/, logs, caches
    BINARY = "binary"
    TOO_LARGE = "too-large"
    DOTFILE = "dotfile"  # .git/, .idea/ … (NOT .env — that goes to redaction, see below)
    TESTS = "tests"  # test code: not attack surface for AI analysis; still secret-scanned
    LOCALE = "locale"  # translations / lang files
    USER_EXCLUDE = "user-exclude"
    SECRET_FILE = "secret-file"  # .env, *.pem, … : never sent to the model, but scanned for secrets findings


class ScanMode(StrEnum):
    FULL = "full"  # every included file goes to the engine and (within budget) the AI
    INCREMENTAL = "incremental"  # engine still indexes everything; AI sees only files changed since the baseline


class StackDetection(BaseModel):
    stack: Stack
    root: str = Field(description="Relative dir where this stack lives ('.' or e.g. 'frontend')")
    evidence: list[str] = Field(description="Files/keys that proved it, e.g. 'composer.json: laravel/framework ^11'")
    version: str | None = None


class AnalysisSetEntry(BaseModel):
    path: str
    size_bytes: int
    language: Language
    stack: Stack | None = None
    included: bool
    reason: ExclusionReason | None = None
    est_tokens: int = Field(ge=0, description="Estimator input; ~bytes/3.5 for code")
    digest: str | None = Field(default=None, description="sha256 of content for included files (baseline diffing)")
    changed: bool = Field(default=True, description="False only in incremental mode when digest == baseline digest")


class AnalysisSet(BaseModel):
    """What the AI is allowed to see. The consent banner names this."""

    schema_version: str = "1"
    target_root: str
    stacks: list[StackDetection]
    entries: list[AnalysisSetEntry]
    included_files: int
    included_bytes: int
    included_tokens: int
    excluded_files: int
    excluded_by_reason: dict[str, int]
    rules_source: str = Field(description="Which config produced the include/exclude rules")
    # Incremental scanning (see target/baseline.py). In FULL mode changed_* == included_*.
    mode: ScanMode = ScanMode.FULL
    baseline_run_id: str | None = None
    changed_files: int = Field(default=0, description="Included files whose digest differs from the baseline")
    changed_tokens: int = Field(default=0, description="est_tokens over changed included files — the AI budget driver")
