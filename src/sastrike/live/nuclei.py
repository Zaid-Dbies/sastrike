"""Nuclei-in-Docker runner for CVE findings.

Nuclei goes through the same live gates as the safe client (one gate for everything live):
  * the scanned URL must be the registered `LiveTarget`'s own origin (`nuclei_precheck`);
  * a production target asks the user first (`pause`) and is skipped unless they say yes;
  * the image is pinned by digest (`config/engines.yaml` `nuclei.image`; unpinned is refused);
  * the default bridge network + `host.docker.internal` (never `--network host`);
  * `-exclude-tags intrusive,dos,fuzz` always, `-rate-limit` from `live.requests_per_second`,
    `-timeout` from `live.request_timeout_s`, `-max-host-error` like the site-hurt rule;
  * one audit line before the run and one after it.
`build_nuclei_argv` and `nuclei_precheck` are pure so the gates are testable without Docker."""
from __future__ import annotations

import asyncio
import json
import re
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
from pydantic import BaseModel, Field, field_validator

from sastrike.config import DEFAULT_CONFIG_DIR, LiveConfig
from sastrike.contracts.finding import Confidence, Engine, Finding
from sastrike.live.targets import LiveTarget
from sastrike.live.verify_schemas import LiveVerdict

if TYPE_CHECKING:
    from sastrike.live.audit import LiveAudit

SAFETY_EXCLUDE_TAGS: tuple[str, ...] = ("intrusive", "dos", "fuzz")
_TEMPLATES_VOLUME = "sastrike-nuclei-templates:/root/nuclei-templates"
_DOCKER_HOST_ALIAS = "host.docker.internal"


class NucleiError(RuntimeError):
    pass


class NucleiRefused(NucleiError):
    """A live gate refused the run (off-origin URL, or the user declined a production target)."""


class NucleiResult(BaseModel):
    template_id: str
    matched: bool
    # True only with proof the template was loaded and the host was not skipped. A no-match without
    # that proof (tag-excluded, missing template, host skipped) must never become "fake".
    executed: bool = False
    note: str = ""
    severity: str = ""
    matched_at: str = ""
    raw: str = ""


class NucleiSettings(BaseModel):
    image: str
    exclude_tags: list[str] = Field(default_factory=lambda: list(SAFETY_EXCLUDE_TAGS))
    timeout_s: int = Field(default=120, ge=1)
    max_host_error: int = Field(default=3, ge=1)

    @field_validator("image")
    @classmethod
    def _pinned(cls, v: str) -> str:
        if not re.search(r"@sha256:[0-9a-f]{64}$", v):
            raise ValueError(f"nuclei image must be pinned by digest (<name>@sha256:<64 hex>), got {v!r}")
        return v

    @field_validator("exclude_tags")
    @classmethod
    def _keep_safety_tags(cls, v: list[str]) -> list[str]:
        # Safety only gets stricter: config may add tags, never drop the three safety ones.
        out = list(SAFETY_EXCLUDE_TAGS)
        out += [t for t in v if t not in out]
        return out


def load_nuclei_settings(config_dir: Path | None = None) -> NucleiSettings:
    """Read the `nuclei:` section of `config/engines.yaml`. Missing section -> NucleiError (there is
    no unpinned fallback image). Default dir: SASTRIKE_CONFIG_DIR setting, else the repo's config/
    (same resolution as the engine step)."""
    from sastrike.config import load_settings
    from sastrike.engine.registry import load_engines_config

    cdir = config_dir or load_settings().sastrike_config_dir or DEFAULT_CONFIG_DIR
    data = load_engines_config(Path(cdir))
    section = data.get("nuclei")
    if not isinstance(section, dict):
        raise NucleiError("config/engines.yaml has no `nuclei:` section (pinned image required)")
    return NucleiSettings.model_validate(section)


def is_cve_finding(f: Finding) -> bool:
    return f.rule_id.upper().startswith("CVE-") or f.engine == Engine.NUCLEI


def nuclei_verdict(result: NucleiResult | None, exc: Exception | None) -> LiveVerdict:
    if exc is not None:
        return LiveVerdict(verdict="unsure", reason=str(exc), proof_step_index=None, confidence=Confidence.LOW)
    if result is not None and result.matched:
        return LiveVerdict(verdict="real", reason="Nuclei template matched", proof_step_index=None, confidence=Confidence.HIGH)
    if result is None:
        return LiveVerdict(verdict="unsure", reason="no result", proof_step_index=None, confidence=Confidence.LOW)
    if not result.executed:
        reason = "template not run (excluded tag or missing)"
        if result.note:
            reason += f": {result.note}"
        return LiveVerdict(verdict="unsure", reason=reason, proof_step_index=None, confidence=Confidence.LOW)
    return LiveVerdict(verdict="fake", reason="Nuclei template ran and did not match",
                       proof_step_index=None, confidence=Confidence.MEDIUM)


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _origin(url: str) -> tuple[str, str, int]:
    u = httpx.URL(url)
    return (u.scheme, (u.host or "").lower(), u.port or _default_port(u.scheme))


def origin_str(url: str) -> str:
    scheme, host, port = _origin(url)
    return f"{scheme}://{host}:{port}"


def _rewrite_url_for_docker(url: str) -> str:
    """The container runs on the default bridge network, where 127.0.0.1/localhost is the container
    itself. Point loopback URLs at the host via host.docker.internal (mapped by --add-host on Linux,
    built in on Docker Desktop)."""
    return re.sub(r"^(https?://)(?:127\.0\.0\.1|localhost)(?=[:/]|$)", rf"\g<1>{_DOCKER_HOST_ALIAS}", url)


def nuclei_precheck(target: LiveTarget, url: str, *, pause: Callable[[str], bool]) -> str | None:
    """The live gates Nuclei must pass before any container starts. Returns a refusal reason, or None
    when the run may go ahead."""
    try:
        if _origin(url) != _origin(target.url):
            return f"url is not the registered target origin ({origin_str(target.url)})"
    except (httpx.InvalidURL, ValueError, TypeError):
        return "url is not the registered target origin (unparseable url)"
    if target.kind == "production" and not pause(
        f"Nuclei wants to run a CVE template against PRODUCTION target {target.name!r} "
        f"({origin_str(target.url)}). Continue?"
    ):
        return "user declined Nuclei on a production target"
    return None


def _rate_limit(live_cfg: LiveConfig) -> tuple[int, str | None]:
    """(count, duration). Never faster than configured: rps >= 1 -> floor(rps) per second (nuclei's
    default window); rps < 1 -> floor(rps*60) per minute (at least 1/min)."""
    rps = live_cfg.requests_per_second
    if rps >= 1:
        return int(rps), None
    return max(1, int(rps * 60)), "1m"


def _rate_limit_args(live_cfg: LiveConfig) -> list[str]:
    count, duration = _rate_limit(live_cfg)
    args = ["-rate-limit", str(count)]
    if duration is not None:
        args += ["-rate-limit-duration", duration]
    return args


_LOADED_RE = re.compile(r"Templates loaded for (?:current )?scan:\s*(\d+)", re.IGNORECASE)
_NOT_RUN_RE = re.compile(r"no templates|could not find template|unresponsive|skipped .* from target list",
                         re.IGNORECASE)


def _templates_loaded(stderr_text: str) -> int | None:
    found = _LOADED_RE.findall(stderr_text)
    return int(found[-1]) if found else None


def _proof_of_run(stderr_text: str) -> tuple[bool, str]:
    """Did the template really run against the host? Needs "Templates loaded ...: N" with N >= 1 in
    nuclei's log (stderr) and no sign the template was dropped or the host skipped."""
    loaded = _templates_loaded(stderr_text)
    bad = _NOT_RUN_RE.search(stderr_text)
    if bad:
        return False, bad.group(0)[:120]
    if loaded is None:
        return False, "no template-load evidence in nuclei output"
    if loaded < 1:
        return False, "0 templates loaded"
    return True, ""


def build_nuclei_argv(cve_id: str, url: str, *, settings: NucleiSettings, live_cfg: LiveConfig,
                      container_name: str) -> list[str]:
    """The exact `docker run` argv. Pure: no I/O."""
    return [
        "docker", "run", "--rm",
        "--name", container_name,
        f"--add-host={_DOCKER_HOST_ALIAS}:host-gateway",   # default bridge network, never --network host
        "-v", _TEMPLATES_VOLUME,
        settings.image,
        "-id", cve_id,
        "-u", _rewrite_url_for_docker(url),
        "-exclude-tags", ",".join(settings.exclude_tags),
        *_rate_limit_args(live_cfg),
        "-timeout", str(max(1, int(live_cfg.request_timeout_s))),
        "-max-host-error", str(settings.max_host_error),
        "-jsonl",       # nuclei v3 uses -jsonl; results go to stdout, logs to stderr
        "-nc",          # no colour codes in the log. NOT -silent: it hides "Templates loaded ...: N",
                        # the proof the template actually ran (see _proof_of_run)
        "-ni",          # no interactsh (no callbacks to external servers)
        "-duc",         # no update check
    ]


def _parse_matches(stdout: bytes, cve_id: str) -> list[NucleiResult]:
    matches: list[NucleiResult] = []
    for line in stdout.decode(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        info = data.get("info") or {}
        if data.get("matched", False) or data.get("matched-at"):
            matches.append(NucleiResult(
                template_id=data.get("template-id", cve_id),
                matched=True,
                severity=info.get("severity", "") if isinstance(info, dict) else "",
                matched_at=str(data.get("matched-at", "")),
                raw=line[:2000],
            ))
    return matches


async def run_nuclei(cve_id: str, target: LiveTarget, *, live_cfg: LiveConfig, settings: NucleiSettings,
                     audit: LiveAudit, fingerprint: str, pause: Callable[[str], bool],
                     url: str | None = None) -> NucleiResult:
    """Run one CVE template against the registered target. Raises NucleiRefused when a gate says no
    (no container is started), NucleiError on docker/timeout/exit failures."""
    url = url or target.url
    refusal = nuclei_precheck(target, url, pause=pause)
    if refusal is not None:
        audit.log(fingerprint, "nuclei_refused", target_origin=origin_str(target.url),
                  template_id=cve_id, reason=refusal)
        raise NucleiRefused(refusal)

    container_name = f"sastrike-nuclei-{uuid.uuid4().hex[:8]}"
    cmd = build_nuclei_argv(cve_id, url, settings=settings, live_cfg=live_cfg, container_name=container_name)
    audit.log(fingerprint, "nuclei_start", target_origin=origin_str(target.url), target_kind=target.kind,
              template_id=cve_id, image=settings.image, exclude_tags=",".join(settings.exclude_tags),
              rate_limit=_rate_limit(live_cfg)[0], rate_limit_duration=_rate_limit(live_cfg)[1] or "1s",
              request_timeout_s=int(live_cfg.request_timeout_s),
              max_host_error=settings.max_host_error, timeout_s=settings.timeout_s)

    stdout = b""
    stderr = b""
    returncode: int | None = None
    try:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=settings.timeout_s)
            except TimeoutError:
                proc.kill()
                # Also kill the detached container
                try:
                    kill_proc = await asyncio.create_subprocess_exec(
                        "docker", "kill", container_name,
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                    )
                    await asyncio.wait_for(kill_proc.wait(), timeout=5)
                except Exception:
                    pass
                await proc.wait()
                raise NucleiError(f"Nuclei timed out after {settings.timeout_s}s")
            returncode = proc.returncode
        except FileNotFoundError as exc:
            raise NucleiError(f"docker not found: {exc}") from exc
        except NucleiError:
            raise
        except Exception as exc:
            raise NucleiError(str(exc)) from exc
    except NucleiError as exc:
        audit.log(fingerprint, "nuclei_done", target_origin=origin_str(target.url), template_id=cve_id,
                  matches=0, exit_code=returncode, error=str(exc))
        raise

    matches = _parse_matches(stdout, cve_id)
    stderr_text = stderr.decode(errors="replace") if stderr else ""
    executed, note = _proof_of_run(stderr_text)
    audit.log(fingerprint, "nuclei_done", target_origin=origin_str(target.url), template_id=cve_id,
              matches=len(matches), exit_code=returncode,
              templates_loaded=_templates_loaded(stderr_text), executed=executed or bool(matches))

    if matches:
        return matches[0]

    # No match line — check exit code
    if returncode not in (0, None):
        stderr_tail = stderr.decode(errors="replace")[-500:] if stderr else ""
        raise NucleiError(f"Nuclei exited {returncode}: {stderr_tail.strip()}")

    return NucleiResult(template_id=cve_id, matched=False, executed=executed, note=note)
