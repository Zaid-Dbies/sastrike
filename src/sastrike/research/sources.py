"""Research Center: public sources (OSV, NVD) behind a host allow-list.

Outbound requests from this module may contain ONLY topic names, package names, ecosystems,
versions, and NVD date/paging params -- never target code, file paths, findings or the user's
notes. `SafeClient` enforces an exact allow-list of hosts and https-only,
and never follows redirects, so nothing here can be tricked into talking to another host."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx

from sastrike.research.schemas import Advisory, Topic

ALLOWED_HOSTS = frozenset({"api.osv.dev", "services.nvd.nist.gov"})

_OSV_QUERY_URL = "https://api.osv.dev/v1/query"
_NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_MAX_DETAILS_CHARS = 4000
_MAX_ADVISORIES_PER_TOPIC = 30
_MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MB; enforced against actual bytes read, not
# Content-Length (a hostile/misconfigured server can lie about or omit that header).
_HTTPS_DEFAULT_PORT = 443


def _check_url(url: str) -> httpx.URL:
    parsed = httpx.URL(url)
    if parsed.scheme != "https":
        raise ValueError(f"refusing non-https URL: {url}")
    host = (parsed.host or "").lower()
    if host not in ALLOWED_HOSTS:
        raise ValueError(f"refusing disallowed host: {host}")
    if parsed.port is not None and parsed.port != _HTTPS_DEFAULT_PORT:
        raise ValueError(f"refusing non-default port: {parsed.port}")
    return parsed


def _read_capped(response: httpx.Response, cap: int = _MAX_RESPONSE_BYTES) -> bytes:
    """Read a streamed response body, aborting once `cap` bytes have actually been received.

    Deliberately does not trust `Content-Length` (which a hostile or misconfigured server can
    omit or lie about) -- it counts real bytes as they arrive.
    """
    total = 0
    chunks: list[bytes] = []
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > cap:
            raise ValueError(f"response exceeded {cap} byte cap")
        chunks.append(chunk)
    return b"".join(chunks)


class UnexpectedResponseShape(ValueError):
    """The source answered with valid JSON that is not an object (a list, string, number, ...). Raised
    so `gather` records the topic as a failure instead of silently reporting zero advisories."""

    def __init__(self) -> None:
        super().__init__("unexpected response shape")


def _top_level_dict(data: object) -> dict:
    if not isinstance(data, dict):
        raise UnexpectedResponseShape()
    return data


def _as_dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list:
    return value if isinstance(value, list) else []


def _as_str(value: object) -> str | None:
    return value if isinstance(value, str) else None


class SafeClient:
    """An httpx.Client restricted to ALLOWED_HOSTS, https-only, and never following redirects.

    Tests inject `transport` (an `httpx.MockTransport`) so no real network call is ever made.
    """

    def __init__(self, transport: httpx.BaseTransport | None = None) -> None:
        self._client = httpx.Client(timeout=20, transport=transport, follow_redirects=False)

    def get_json(self, url: str, params: dict[str, object] | None = None) -> object:
        _check_url(url)
        with self._client.stream("GET", url, params=params) as response:
            response.raise_for_status()
            content = _read_capped(response)
        return json.loads(content)

    def post_json(self, url: str, body: dict[str, object]) -> object:
        _check_url(url)
        with self._client.stream("POST", url, json=body) as response:
            response.raise_for_status()
            content = _read_capped(response)
        return json.loads(content)

    def close(self) -> None:
        self._client.close()


def _osv_severity(vuln: dict) -> str | None:
    severities = _as_list(vuln.get("severity"))
    if severities:
        first = severities[0]
        if isinstance(first, dict):
            score = _as_str(first.get("score"))
            if score:
                return score
    database_specific = _as_dict(vuln.get("database_specific"))
    severity = _as_str(database_specific.get("severity"))
    if severity:
        return severity
    return None


def fetch_osv(client: SafeClient, topic: Topic) -> list[Advisory]:
    """Query OSV for a `package` topic. Only name, ecosystem and version leave the machine."""
    if topic.kind != "package":
        return []

    body: dict[str, object] = {"package": {"name": topic.name, "ecosystem": topic.ecosystem}}
    if topic.version is not None:
        body["version"] = topic.version

    data = client.post_json(_OSV_QUERY_URL, body)
    vulns = _as_list(_top_level_dict(data).get("vulns"))

    advisories: list[Advisory] = []
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        vuln_id = _as_str(vuln.get("id"))
        if not vuln_id:
            continue
        details = _as_str(vuln.get("details")) or ""
        summary = _as_str(vuln.get("summary")) or ""
        advisories.append(
            Advisory(
                id=vuln_id,
                source="osv",
                topic=topic.name,
                summary=summary,
                details=details[:_MAX_DETAILS_CHARS],
                severity=_osv_severity(vuln),
                published=_as_str(vuln.get("published")),
                url=f"https://osv.dev/vulnerability/{vuln_id}",
            )
        )
    return advisories


def _nvd_summary(cve: dict) -> str:
    for description in _as_list(cve.get("descriptions")):
        if isinstance(description, dict) and description.get("lang") == "en":
            return _as_str(description.get("value")) or ""
    return ""


def _nvd_severity(cve: dict) -> str | None:
    metrics = _as_dict(cve.get("metrics"))
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = _as_list(metrics.get(key))
        if not entries:
            continue
        first = entries[0]
        if not isinstance(first, dict):
            continue
        cvss_data = _as_dict(first.get("cvssData"))
        severity = _as_str(cvss_data.get("baseSeverity")) or _as_str(first.get("baseSeverity"))
        if severity:
            return severity
    return None


def fetch_nvd(client: SafeClient, topic: Topic, days: int = 120) -> list[Advisory]:
    """Query NVD for a `custom` topic by keyword. Only the topic name and dates leave the
    machine."""
    if topic.kind != "custom":
        return []

    now = datetime.now(UTC)
    start = now - timedelta(days=days)
    params = {
        "keywordSearch": topic.name,
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": 20,
    }

    data = client.get_json(_NVD_CVE_URL, params=params)
    vulnerabilities = _as_list(_top_level_dict(data).get("vulnerabilities"))

    advisories: list[Advisory] = []
    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = _as_str(cve.get("id"))
        if not cve_id:
            continue
        description = _nvd_summary(cve)
        advisories.append(
            Advisory(
                id=cve_id,
                source="nvd",
                topic=topic.name,
                summary=description,
                details=description[:_MAX_DETAILS_CHARS],
                severity=_nvd_severity(cve),
                published=_as_str(cve.get("published")),
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            )
        )
    return advisories


def gather(topics: list[Topic], client: SafeClient) -> tuple[list[Advisory], list[str]]:
    """Fetch advisories for every topic, deduplicated by id (newest first, capped at 30 per
    topic). A failure for one topic is recorded and never stops the others."""
    all_advisories: list[Advisory] = []
    failures: list[str] = []

    for topic in topics:
        if topic.kind == "package":
            source = "osv"
            fetcher = fetch_osv
        elif topic.kind == "custom":
            source = "nvd"
            fetcher = fetch_nvd
        else:
            continue

        try:
            advisories = fetcher(client, topic)
        except (httpx.HTTPError, ValueError, AttributeError, TypeError, KeyError) as exc:
            # ValueError covers the allow-list check and JSON decode errors; the fetchers guard
            # every dict/list access against a hostile/malformed response, but the extra
            # exception types are a backstop so a topic can never take the whole run down.
            failures.append(f"{topic.name}: {source} failed ({exc})")
            continue

        seen: dict[str, Advisory] = {}
        for advisory in advisories:
            seen[advisory.id] = advisory
        deduped = sorted(seen.values(), key=lambda a: a.published or "", reverse=True)
        all_advisories.extend(deduped[:_MAX_ADVISORIES_PER_TOPIC])

    return all_advisories, failures
