"""One-time-per-analysis-set consent: what leaves this machine, and to whom.

Consent is keyed by `consent_digest(aset, provider)` — a sha256 over the sorted included paths and
the provider name. A changed include set (or a different provider) produces a different digest, which
re-prompts. The consent file (`RedactionConfig.consent_file`, `~`-expanded) is a small JSON list of
`ConsentRecord`s, appended to over time.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

from pydantic import BaseModel

from sastrike.config import RedactionConfig
from sastrike.contracts import AnalysisSet
from sastrike.logging import get_logger

log = get_logger(__name__)

CONSENT_VERSION = "1"


class ConsentRecord(BaseModel):
    accepted_at: datetime
    provider: str
    base_url: str | None
    analysis_set_digest: str
    version: str


def consent_digest(aset: AnalysisSet, provider: str) -> str:
    """sha256 over sorted included paths + provider. A changed include set re-prompts."""
    included_paths = sorted(e.path for e in aset.entries if e.included)
    base = "\n".join([provider, *included_paths])
    return hashlib.sha256(base.encode("utf-8")).hexdigest()


def _consent_path(cfg: RedactionConfig) -> Path:
    from sastrike.config import data_dir_is_set, data_root

    # Left at its default, the consent record follows the data folder when one is set.
    if data_dir_is_set() and cfg.consent_file == RedactionConfig.model_fields["consent_file"].default:
        return data_root() / "consent.json"
    return Path(cfg.consent_file).expanduser()


def _load_records(cfg: RedactionConfig) -> list[dict]:
    path = _consent_path(cfg)
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return data if isinstance(data, list) else []


def has_consent(cfg: RedactionConfig, digest: str) -> bool:
    return any(rec.get("analysis_set_digest") == digest for rec in _load_records(cfg))


def _endpoint_host(provider: str, base_url: str | None) -> str:
    from sastrike.router.providers import PROVIDERS, endpoint_host

    if provider in PROVIDERS and (base_url or PROVIDERS[provider].kind != "responses"):
        return endpoint_host(PROVIDERS[provider], base_url)
    if base_url:
        host = urlparse(base_url).hostname
        if host:
            return host
        return base_url
    if provider == "openai":
        return "api.openai.com"
    return "(default endpoint)"


def render_banner(aset: AnalysisSet, provider: str, base_url: str | None, models: list[str], host: str | None = None) -> str:
    """Names exactly what leaves the machine, and what never does. `host`, when given, is shown as
    is (several providers in use); otherwise it is worked out from `provider` and `base_url`."""
    host = host or _endpoint_host(provider, base_url)
    included = [e for e in aset.entries if e.included]
    top_dirs = sorted({e.path.split("/", 1)[0] if "/" in e.path else "(root)" for e in included})
    stack_names = sorted({sd.stack.value for sd in aset.stacks}) or ["(none detected)"]
    model_lines = "\n".join(f"    - {m}" for m in models) or "    (none configured)"
    top_dir_lines = ", ".join(top_dirs) if top_dirs else "(none)"

    lines = [
        "Sastrike — what is about to leave this machine",
        "=" * 50,
        f"Provider:        {provider}",
        f"Endpoint host:   {host}",
        "Models:",
        model_lines,
        "",
        (
            f"Files sent:      {aset.included_files} files, {aset.included_bytes} bytes "
            f"(~{aset.included_tokens} tokens)"
        ),
        f"Stacks detected: {', '.join(stack_names)}",
        f"Top-level dirs included: {top_dir_lines}",
        "",
        "Secret-bearing files (.env, *.pem, *.key, id_rsa*, ...) are NEVER sent to the model.",
        (
            "Any hardcoded secret found in a file that IS sent is redacted in place before it leaves "
            "this machine — the model only ever sees <REDACTED:kind:digest> placeholders, never the "
            "real value."
        ),
        "",
        "The following NEVER leave this machine, under any circumstances:",
        "  - excluded directories/files (vendor, node_modules, storage, build artifacts, .git, ...)",
        "  - secret files themselves (.env and friends) — only their redaction findings are recorded",
        (
            "  - findings (candidate, validated or otherwise) are never sent to the internet; they stay "
            "in the local run directory"
        ),
        "",
        (
            "Consent is one-time per (analysis-set digest, provider). If the set of included files "
            "changes, you will be asked again."
        ),
        "Passing --yes on the CLI accepts this banner non-interactively.",
        "",
        (
            "Separately, `sastrike index` (no AI, no consent needed for the rest) sends only package "
            "names/versions from lockfiles to api.osv.dev for the SCA check, unless sca.osv.offline "
            "is set — this banner covers the AI/model path only."
        ),
    ]
    return "\n".join(lines)


def record_consent(cfg: RedactionConfig, record: ConsentRecord) -> None:
    path = _consent_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    records = _load_records(cfg)
    records.append(json.loads(record.model_dump_json()))
    path.write_text(json.dumps(records, indent=2, default=str), encoding="utf-8")
    log.info("consent.recorded", provider=record.provider, digest=record.analysis_set_digest)


def make_consent_record(provider: str, base_url: str | None, digest: str) -> ConsentRecord:
    """Convenience constructor for the current moment, schema version CONSENT_VERSION."""
    return ConsentRecord(
        accepted_at=datetime.now(UTC),
        provider=provider,
        base_url=base_url,
        analysis_set_digest=digest,
        version=CONSENT_VERSION,
    )
