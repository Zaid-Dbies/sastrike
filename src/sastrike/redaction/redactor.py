"""Secrets redactor: line-preserving, deterministic, never returns a raw secret.

`Redactor` scans text for common secret patterns and replaces each match with a placeholder of the
form `<REDACTED:{kind}:{digest}>` (digest = first 4 hex chars of sha256(secret)). It never stores the
secret itself — only a per-run `digest -> kind` map — so the same secret found in two different files
always gets the exact same placeholder.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from pathlib import Path

from pydantic import BaseModel

from sastrike.config import RedactionConfig
from sastrike.contracts import Confidence, Engine, Finding, Location, Severity, compute_fingerprints
from sastrike.logging import get_logger

log = get_logger(__name__)


class Redaction(BaseModel):
    kind: str
    path: str
    line: int
    digest: str
    placeholder: str
    in_secret_file: bool = False  # .env / *.pem etc. — expected to hold secrets; reported at lower severity
    in_test_code: bool = False  # tests/ fixtures: reported LOW ("credential in test code")


class RedactionResult(BaseModel):
    redacted_text: str
    redactions: list[Redaction]


# ---------------------------------------------------------------- placeholder-ish values, never real secrets
_PLACEHOLDER_VALUES = {
    "changeme", "change-me", "change_me", "xxx", "xxxx", "xxxxxxxx", "password", "passwd", "secret", "token",
    "example", "sample", "test", "null", "none", "undefined", "todo", "placeholder", "redacted", "hidden",
    "your_password", "your-password", "yourpassword", "your_secret", "your-secret", "your_token",
}
_PLACEHOLDER_VALUE_RE = re.compile(
    r"^(your[-_ ].*|<.*>|\{\{.*\}\}|\$\{.*\}|%.*%|\*{3,}|x{3,}|\.{3,}|\[.*\]|\(.*\))$", re.IGNORECASE
)


def _looks_like_placeholder(value: str) -> bool:
    if value.lower() in _PLACEHOLDER_VALUES:
        return True
    return bool(_PLACEHOLDER_VALUE_RE.match(value))


# ---------------------------------------------------------------- multi-line private key blocks
# Any header that names a private key: bare (PKCS#8), RSA, EC, DSA, OPENSSH, ENCRYPTED, and PGP's
# `PGP PRIVATE KEY BLOCK`. The words before PRIVATE KEY are left open so a new key type is not missed.
_PRIVATE_KEY_LABEL = r"(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?"
_PRIVATE_KEY_BLOCK_RE = re.compile(
    rf"-----BEGIN {_PRIVATE_KEY_LABEL}-----.*?-----END {_PRIVATE_KEY_LABEL}-----",
    re.DOTALL,
)

# ---------------------------------------------------------------- single-line secret patterns
# A credential-ish key name: an optional prefix (DB_, client_, x-) + keyword + optional _key/_token suffix.
_KEY = (
    r"[A-Za-z0-9_.-]*?(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|auth)"
    r"(?:[_.-]?(?:key|token|secret|password))?"
)
# One character of a quoted value (no quote, whitespace or backslash) / of an unquoted value (also no
# brackets, separators or comment marker, so calls, lookups and `${VAR}` never match).
# In every pattern, runs of whitespace are written so they can be matched one way only: `\s*(?:-\s*)?`,
# never `\s*-?\s*`. The second form tries every split of a long run of spaces and takes minutes on one.
_QVALUE = r"[^'\"\s\\]"
_VALUE = r"[^'\"\s\\()\[\]{},;#]"

# Quoted key (optionally prefixed: DB_PASSWORD, client_secret, $config["api_key"]) with `=>`, `:` or `=`
# and a quoted value: PHP arrays, JSON, Python dicts. `\\?` before each quote also matches the
# JSON-escaped form (a tool result is a JSON string), so the router's egress guard sees it too.
# The look-behind names every character the key's own prefix accepts, so a key is tried once, from
# where its name starts, and not again from each `_`, `.` or `-` inside it.
_QUOTED_KEY_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_.-]){_KEY}\\?['\"]?\]?\s*(?:=>|[:=])\s*\\?['\"](?P<secret>{_QVALUE}{{6,}})\\?['\"]"
    r"(?!\s*(?:=>|[:=]))"  # a quoted word followed by an operator is the next KEY, not this key's value
)
# The two line-anchored patterns below also accept Sastrike's own line prefixes — `12| ` (numbered file
# views in prompts / read_file) and `path:12: ` (grep) — so the router's egress guard can re-check them.
_VIEW_PREFIX = r"(?:\d+\|\s?|[\w./-]+:\d+:\s?)?"
# .env / shell / Dockerfile / compose-list style: SECRET_KEY=abc123, export DB_PASSWORD=..., ENV X=...,
# ARG X=..., - X=... and the compose list item with the whole pair in quotes, - "X=...". Dockerfile
# instruction names are not case-sensitive, so the three keywords are matched in either case.
_ENV_STYLE_RE = re.compile(
    rf"^{_VIEW_PREFIX}\s*(?:-\s*|(?i:export|env|arg)\s+)?['\"]?"
    r"[A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|_KEY|APIKEY)"
    rf"\s*=\s*['\"]?(?P<secret>{_VALUE}{{6,}})['\"]?\s*(?:[;,]\s*)?(?:#.*)?$"
)
# Unquoted YAML: `password: S3cret!`, `POSTGRES_PASSWORD: x` (docker-compose), `- token: x`.
_YAML_RE = re.compile(
    rf"(?i)^{_VIEW_PREFIX}\s*(?:-\s*)?['\"]?{_KEY}['\"]?\s*:\s*(?P<secret>{_VALUE}{{6,}})\s*(?:#.*)?$"
)

# The three relaxed patterns also match plenty of non-secrets (Laravel validation rules and casts, type
# annotations, variable references), so their values must also pass `_looks_like_non_secret`.
_RELAXED_PATTERNS = {_QUOTED_KEY_RE, _ENV_STYLE_RE, _YAML_RE}
_VALIDATION_RULES_RE = re.compile(r"[a-z_]+(?::[^|]*)?(?:\|[a-z_]+(?::[^|]*)?)+")
_DOTTED_NAME_RE = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
_CONSTANT_NAME_RE = re.compile(r"[A-Z]+(?:_[A-Z]+)+")
# A CLOSED list of words that follow a credential key without being a credential: Laravel casts and single
# validation rules (`'password' => 'hashed'`), type annotations (`password: SecretStr`). Any other
# letters-only value — `supersecret`, `postgres`, `letmein` — is a real (weak) password and is redacted.
_CAST_AND_TYPE_WORDS = frozenset(w.lower() for w in (
    "hashed", "encrypted", "string", "str", "boolean", "bool", "integer", "int", "float", "double", "decimal",
    "array", "object", "json", "collection", "date", "datetime", "immutable_date", "immutable_datetime",
    "timestamp", "required", "nullable", "sometimes", "confirmed", "SecretStr", "SecretBytes", "Optional",
    "bytes", "text", "varchar", "char", "any", "unknown", "number",
))


def _looks_like_non_secret(value: str, pattern: re.Pattern[str]) -> bool:
    """Only for the relaxed patterns. Not a secret: a `$VAR`, a validation-rule list (`required|min:8`) or
    a dotted name (`settings.SECRET_KEY`); for KEY=value lines an ALL_CAPS multi-word constant name
    (`DEFAULT_API_KEY`); for quoted-key / YAML lines a known cast or type word (`hashed`, `SecretStr`).
    KEY=value lines never get the cast/type skip: casts and type hints do not occur there."""
    if value.startswith("$") or _VALIDATION_RULES_RE.fullmatch(value) or _DOTTED_NAME_RE.fullmatch(value):
        return True
    if pattern is _ENV_STYLE_RE:
        return bool(_CONSTANT_NAME_RE.fullmatch(value))
    return value.lower() in _CAST_AND_TYPE_WORDS


# An env lookup with a hardcoded fallback — the fallback IS the secret when the variable is unset:
# `env('DB_PASSWORD', 'x')` (Laravel config/*.php), `os.environ.get('SECRET_KEY', 'x')`, `os.getenv(...)`,
# `process.env.DB_PASSWORD || 'x'` / `?? 'x'`, `$_ENV['DB_PASSWORD'] ?? 'x'`. Only credential-named
# variables; the placeholder allow-list still applies (`''`, `null`, `changeme` are never redacted).
# `\\?` before each quote also matches the JSON-escaped form the egress guard sees.
_ENV_NAME = r"\\?['\"][A-Za-z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|_KEY|APIKEY)[A-Za-z0-9_]*\\?['\"]"
_ENV_DEFAULT_VALUE = r"\\?['\"`](?P<secret>[^'\"`\\\n]{6,})\\?['\"`]"
_ENV_DEFAULT_CALL_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_])(?:env|getenv|os\.environ\.get|os\.getenv)\(\s*{_ENV_NAME}\s*,\s*{_ENV_DEFAULT_VALUE}"
)
_ENV_DEFAULT_OR_RE = re.compile(
    r"(?i)(?:process\.env\.[A-Za-z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|_KEY|APIKEY)[A-Za-z0-9_]*"
    rf"|(?:process\.env|\$_ENV|\$_SERVER)\[\s*{_ENV_NAME}\s*\])\s*(?:\|\||\?\?|\bor\b)\s*{_ENV_DEFAULT_VALUE}"
)

# scheme://user:password@host. The scheme has a length limit (the longest in use, such as
# `postgresql+psycopg2`, are under 20 characters): without one, every position in a long unbroken run
# of letters and digits starts its own scan to the end of the run, and one such line takes minutes.
_DB_URL_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]{0,30}://[^:/@\s'\"]+:(?P<secret>[^@/\s'\"]+)@")

# (kind, compiled pattern, name of the group holding the exact secret span to replace)
_LINE_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("laravel_app_key", re.compile(r"APP_KEY\s*=\s*base64:(?P<secret>[A-Za-z0-9+/=]+)"), "secret"),
    ("aws_access_key", re.compile(r"(?P<secret>AKIA[0-9A-Z]{16})"), "secret"),
    (
        "aws_secret_key",
        re.compile(r"(?i)aws.{0,20}secret.{0,10}['\"](?P<secret>[A-Za-z0-9+/]{40})['\"]"),
        "secret",
    ),
    ("openai_key", re.compile(r"(?P<secret>sk-[A-Za-z0-9_-]{20,})"), "secret"),
    ("github_token", re.compile(r"(?P<secret>gh[pousr]_[A-Za-z0-9]{36,})"), "secret"),
    ("stripe_key", re.compile(r"(?P<secret>(?:sk|rk)_live_[A-Za-z0-9]{10,})"), "secret"),
    ("google_api_key", re.compile(r"(?P<secret>AIza[0-9A-Za-z_-]{35})"), "secret"),
    ("slack_token", re.compile(r"(?P<secret>xox[baprs]-[A-Za-z0-9-]+)"), "secret"),
    (
        "jwt",
        re.compile(r"(?P<secret>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
        "secret",
    ),
    ("db_url", _DB_URL_RE, "secret"),
    (
        "high_entropy_hex",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|auth|key)"
            r"\s*[:=]\s*['\"](?P<secret>[0-9a-fA-F]{32,})['\"]"
        ),
        "secret",
    ),
    (
        "generic_password",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|auth)"
            r"\s*[:=]\s*['\"](?P<secret>[^'\"]{8,})['\"]"
        ),
        "secret",
    ),
    ("env_default", _ENV_DEFAULT_CALL_RE, "secret"),
    ("env_default", _ENV_DEFAULT_OR_RE, "secret"),
    ("generic_password", _QUOTED_KEY_RE, "secret"),
    ("env_secret", _ENV_STYLE_RE, "secret"),
    ("generic_password", _YAML_RE, "secret"),
]

_FINDING_SNIPPET_MAX = 4000  # the limit on Finding.snippet

_SECRET_KEY_NAME_RE = re.compile(r"(?i)password|passwd|pwd|secret|token|api[_-]?key|apikey|auth")


class Redactor:
    def __init__(self, cfg: RedactionConfig):
        self.cfg = cfg
        self._placeholder_prefix = cfg.placeholder_format.split("{kind}")[0]
        self._digest_kind: dict[str, str] = {}
        self._line_cache: dict[tuple[str, int], str] = {}

    # ------------------------------------------------------------ helpers
    def _digest(self, secret: str) -> str:
        return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:4]

    def _placeholder(self, kind: str, digest: str) -> str:
        return self.cfg.placeholder_format.format(kind=kind, digest=digest)

    def _record(self, kind: str, secret: str, path: str, line: int, redactions: list[Redaction]) -> str:
        digest = self._digest(secret)
        # Same secret text always maps to the same kind+placeholder, even if a later pattern
        # would have classified it differently.
        actual_kind = self._digest_kind.setdefault(digest, kind)
        placeholder = self._placeholder(actual_kind, digest)
        redactions.append(Redaction(kind=actual_kind, path=path, line=line, digest=digest, placeholder=placeholder))
        return placeholder

    def _apply_line_patterns(self, line: str, path: str, line_no: int, redactions: list[Redaction]) -> str:
        # Note: the quoted patterns require a quoted literal right after the operator and the unquoted
        # ones exclude brackets/parentheses from the value, so lookups like env('X'), config('X'),
        # getenv('X'), os.environ[...] and process.env.X never match.
        for kind, pattern, group in _LINE_PATTERNS:

            def _sub(
                m: re.Match[str], _kind: str = kind, _group: str = group, _pattern: re.Pattern[str] = pattern
            ) -> str:
                secret = m.group(_group)
                if not secret:
                    return m.group(0)
                if self._placeholder_prefix in secret:
                    return m.group(0)  # already redacted by an earlier pattern
                if _looks_like_placeholder(secret):
                    return m.group(0)
                if _pattern in _RELAXED_PATTERNS and _looks_like_non_secret(secret, _pattern):
                    return m.group(0)
                placeholder = self._record(_kind, secret, path, line_no, redactions)
                full = m.group(0)
                m_start = m.start(0)
                g_start, g_end = m.span(_group)
                return full[: g_start - m_start] + placeholder + full[g_end - m_start :]

            line = pattern.sub(_sub, line)
        return line

    # ------------------------------------------------------------ public API
    def redact_text(self, text: str, *, path: str | None = None) -> RedactionResult:
        """Line-preserving redaction: same number of lines in, same number out.

        With a `path` (a file of the target) every redacted line is remembered for `to_findings` /
        `redacted_view`. Without one (free text: a prompt, a tool result, an engine message) nothing is
        remembered — the result's redactions carry path "" and the line number within `text`."""
        cache = path is not None
        path = path or ""
        redactions: list[Redaction] = []
        lines = text.split("\n")
        block_lines: set[int] = set()

        for m in _PRIVATE_KEY_BLOCK_RE.finditer(text):
            start_idx = text.count("\n", 0, m.start())
            end_idx = text.count("\n", 0, m.end())
            digest = self._digest(m.group(0))
            actual_kind = self._digest_kind.setdefault(digest, "private_key_block")
            placeholder = self._placeholder(actual_kind, digest)
            for li in range(start_idx, min(end_idx, len(lines) - 1) + 1):
                lines[li] = placeholder
                if cache:
                    self._line_cache[(path, li + 1)] = placeholder
                block_lines.add(li)
            redactions.append(
                Redaction(kind=actual_kind, path=path, line=start_idx + 1, digest=digest, placeholder=placeholder)
            )

        for idx, line in enumerate(lines):
            if idx in block_lines:
                continue
            new_line = self._apply_line_patterns(line, path, idx + 1, redactions)
            lines[idx] = new_line
            if cache:
                self._line_cache[(path, idx + 1)] = new_line

        redacted_text = "\n".join(lines)
        return RedactionResult(redacted_text=redacted_text, redactions=redactions)

    def redact_file(self, target_root: Path, rel_path: str) -> RedactionResult:
        full_path = Path(target_root) / rel_path
        text = full_path.read_text(encoding="utf-8", errors="replace")
        return self.redact_text(text, path=rel_path)

    def scan_secret_file(self, target_root: Path, rel_path: str) -> list[Redaction]:
        """Every private-key block (a key file: *.pem, *.key, id_rsa) and every KEY=VALUE with a
        non-empty value (.env etc) in a secret file → a redaction.

        The redacted text is never returned — secret files never leave this scan.
        """
        full_path = Path(target_root) / rel_path
        try:
            text = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []

        redactions: list[Redaction] = []
        line_re = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")

        key_lines: set[int] = set()
        for m in _PRIVATE_KEY_BLOCK_RE.finditer(text):
            first = text.count("\n", 0, m.start()) + 1
            last = text.count("\n", 0, m.end()) + 1
            placeholder = self._record("private_key_block", m.group(0), rel_path, first, redactions)
            redactions[-1].in_secret_file = True
            for line_no in range(first, last + 1):
                self._line_cache[(rel_path, line_no)] = placeholder
                key_lines.add(line_no)

        for line_no, raw_line in enumerate(text.split("\n"), start=1):
            if line_no in key_lines:
                continue  # a base64 line ending in "==" would otherwise read as NAME=value
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = line_re.match(raw_line)
            if not m:
                continue
            key, raw_value = m.group(1), m.group(2).strip()
            value = raw_value
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            if not value or _looks_like_placeholder(value):
                continue

            kind = self._classify_env_value(key, value)
            placeholder = self._record(kind, value, rel_path, line_no, redactions)
            redactions[-1].in_secret_file = True
            self._line_cache[(rel_path, line_no)] = f"{key}={placeholder}"

        return redactions

    def _classify_env_value(self, key: str, value: str) -> str:
        if key == "APP_KEY" and value.startswith("base64:"):
            return "laravel_app_key"
        for kind, pattern, group in _LINE_PATTERNS:
            if kind in ("generic_password", "env_secret", "high_entropy_hex", "db_url", "laravel_app_key"):
                continue
            m = pattern.search(value)
            if m and m.group(group) == value:
                return kind
        if re.fullmatch(r"[0-9a-fA-F]{32,}", value):
            return "high_entropy_hex"
        if "://" in value and "@" in value and _DB_URL_RE.search(value):
            return "db_url"
        if _SECRET_KEY_NAME_RE.search(key):
            return "generic_password"
        return "env_value"

    def redacted_view(self, target_root: Path, rel_path: str, *, secret_file: bool = False) -> str:
        """The exact text an emitter saw for `rel_path` — what the validator must match snippets against.
        For secret files (.env, *.pem) every KEY=VALUE line becomes KEY=<placeholder>; line count preserved."""
        if not secret_file:
            return self.redact_file(target_root, rel_path).redacted_text
        self.scan_secret_file(target_root, rel_path)
        text = (target_root / rel_path).read_text(encoding="utf-8", errors="replace")
        out = []
        for line_no, raw in enumerate(text.split("\n"), start=1):
            out.append(self._line_cache.get((rel_path, line_no), raw))
        return "\n".join(out)

    def to_findings(self, redactions: list[Redaction], *, run_id: str, target_root: Path) -> list[Finding]:
        findings: list[Finding] = []
        for r in redactions:
            if r.kind == "env_value":
                # Plain config values (APP_NAME=...) are redacted from the model's view but are not secrets.
                continue
            snippet = self._line_cache.get((r.path, r.line), r.placeholder)
            if r.in_secret_file:
                # A secret inside .env/*.pem is where secrets are supposed to live; the risk is the file
                # being committed or deployed, not the code. Report it, but not as a code-level HIGH.
                severity, title = Severity.LOW, f"Secret stored in secret file {r.path} ({r.kind})"
                desc_tail = " Verify this file is git-ignored, not bundled into builds, and not present in production images."
            elif r.in_test_code:
                severity, title = Severity.LOW, f"Credential in test code {r.path} ({r.kind})"
                desc_tail = " Test fixtures with fixed credentials are expected; confirm the value is not a real account's."
            else:
                severity, title = Severity.HIGH, f"Hardcoded secret ({r.kind}) in {r.path}"
                desc_tail = " Move it to the environment / a secret store and rotate it."

            # Applied last. `snippet` is the redacted line itself (`_line_cache`) — the real line
            # from the redacted view. No index exists yet at the redaction step, so no symbol.
            fingerprint, fingerprint_loc = compute_fingerprints(
                category="secret", cwe="CWE-798", path=r.path, start_line=r.line, rule_id=f"secrets/{r.kind}",
                real_line=snippet,
            )
            findings.append(
                Finding(
                    id=str(uuid.uuid4()),
                    fingerprint=fingerprint,
                    fingerprint_loc=fingerprint_loc,
                    engine=Engine.SECRETS,
                    rule_id=f"secrets/{r.kind}",
                    category="secret",
                    title=title,
                    description=(
                        f"A {r.kind.replace('_', ' ')} was found in {r.path}:{r.line}. "
                        "It was redacted before any code left this machine." + desc_tail
                    ),
                    cwe="CWE-798",
                    owasp_2021="A07:2021",
                    severity=severity,
                    confidence=Confidence.HIGH,
                    location=Location(path=r.path, start_line=r.line),
                    # Cut like every other engine's snippet: a minified file is one very long line.
                    snippet=snippet[:_FINDING_SNIPPET_MAX],
                    run_id=run_id,
                    stack=None,
                )
            )
        log.info("redactor.findings", count=len(findings), run_id=run_id)
        return findings


def redacted_reason(exc: BaseException, redaction_cfg: RedactionConfig | None, *, limit: int = 200) -> str:
    """`<ExceptionClass>: <message>` for coverage/events/logs — secret-shaped text redacted (when a
    redaction config is available) and truncated to `limit` characters."""
    reason = f"{type(exc).__name__}: {exc}"
    if redaction_cfg is not None:
        try:
            reason = Redactor(redaction_cfg).redact_text(reason).redacted_text
        except Exception:  # noqa: BLE001 - never let redacting an error message raise a second error
            reason = f"{type(exc).__name__}: <message withheld>"
    if len(reason) > limit:
        reason = reason[: limit - 3] + "..."
    return reason
