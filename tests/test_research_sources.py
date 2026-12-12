"""Research Center: OSV and NVD sources behind a host allow-list.

Outbound requests must contain ONLY topic names, package names, ecosystems, versions (and NVD
date/paging params) -- never target code, file paths, findings or the user's notes. Only
api.osv.dev and services.nvd.nist.gov, exact match, https only. No real network calls: every
test uses httpx.MockTransport."""

from __future__ import annotations

import json

import httpx
import pytest

from sastrike.research.schemas import Topic
from sastrike.research.sources import (
    ALLOWED_HOSTS,
    SafeClient,
    fetch_nvd,
    fetch_osv,
    gather,
)

_OVERSIZED_BYTES = 5 * 1024 * 1024 + 1  # one byte over sources._MAX_RESPONSE_BYTES (5 MB)


def test_allowed_hosts_are_exact():
    assert ALLOWED_HOSTS == frozenset({"api.osv.dev", "services.nvd.nist.gov"})


def test_osv_request_contains_only_name_ecosystem_version():
    recorded: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded.append(request)
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-good",
                        "summary": "s",
                        "details": "d",
                        "published": "2026-09-01T00:00:00Z",
                        "severity": [{"type": "CVSS_V3", "score": "7.5"}],
                    }
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="laravel/framework", kind="package", ecosystem="Packagist", version="13.17.0")

    advisories = fetch_osv(client, topic)

    assert len(recorded) == 1
    request = recorded[0]
    assert request.url.host == "api.osv.dev"
    body = json.loads(request.content)
    assert set(body.keys()) == {"package", "version"}
    assert body["package"] == {"name": "laravel/framework", "ecosystem": "Packagist"}
    assert body["version"] == "13.17.0"

    assert [a.id for a in advisories] == ["GHSA-good"]
    assert advisories[0].source == "osv"
    assert advisories[0].topic == "laravel/framework"
    assert advisories[0].summary == "s"
    assert advisories[0].details == "d"
    assert advisories[0].severity == "7.5"
    assert advisories[0].published == "2026-09-01T00:00:00Z"
    assert advisories[0].url == "https://osv.dev/vulnerability/GHSA-good"


def test_osv_request_omits_version_when_none():
    recorded: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded.append(request)
        return httpx.Response(200, json={"vulns": []})

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="requests", kind="package", ecosystem="PyPI", version=None)

    fetch_osv(client, topic)

    body = json.loads(recorded[0].content)
    assert set(body.keys()) == {"package"}
    assert body["package"] == {"name": "requests", "ecosystem": "PyPI"}


def test_osv_severity_falls_back_to_database_specific():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-fallback",
                        "summary": "s",
                        "details": "d",
                        "published": "2026-09-01T00:00:00Z",
                        "database_specific": {"severity": "HIGH"},
                    }
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="pkg", kind="package", ecosystem="PyPI", version=None)

    advisories = fetch_osv(client, topic)
    assert advisories[0].severity == "HIGH"


def test_nvd_request_params_only_topic_and_dates():
    recorded: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded.append(request)
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2026-1",
                            "published": "2026-09-01T00:00:00.000",
                            "descriptions": [{"lang": "en", "value": "desc"}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {"cvssData": {"baseSeverity": "HIGH"}}
                                ]
                            },
                        }
                    }
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="laravel sanctum login bugs", kind="custom")

    advisories = fetch_nvd(client, topic)

    assert len(recorded) == 1
    request = recorded[0]
    assert request.url.host == "services.nvd.nist.gov"
    params = dict(request.url.params)
    assert set(params.keys()) == {"keywordSearch", "pubStartDate", "pubEndDate", "resultsPerPage"}
    assert params["keywordSearch"] == "laravel sanctum login bugs"
    assert params["resultsPerPage"] == "20"

    assert [a.id for a in advisories] == ["CVE-2026-1"]
    assert advisories[0].source == "nvd"
    assert advisories[0].summary == "desc"
    assert advisories[0].severity == "HIGH"
    assert advisories[0].url == "https://nvd.nist.gov/vuln/detail/CVE-2026-1"


def test_disallowed_host_and_http_rejected():
    c = SafeClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    with pytest.raises(ValueError):
        c.get_json("https://evil.example.com/x")
    with pytest.raises(ValueError):
        c.get_json("http://api.osv.dev/v1/query")


def test_post_json_disallowed_host_rejected():
    c = SafeClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    with pytest.raises(ValueError):
        c.post_json("https://evil.example.com/x", {"a": 1})


def test_client_does_not_follow_redirects():
    # A redirect response must never be followed to a different host: the client should
    # make exactly one request (never chase the Location header) and treat the 302 as
    # a failure rather than silently returning data from wherever it points.
    recorded: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded.append(request)
        return httpx.Response(302, headers={"location": "https://evil.example.com/steal"})

    c = SafeClient(transport=httpx.MockTransport(handler))
    with pytest.raises(httpx.HTTPError):
        c.get_json("https://api.osv.dev/v1/query")

    assert len(recorded) == 1
    assert all(r.url.host == "api.osv.dev" for r in recorded)


def test_gather_survives_failures():
    good_pkg = Topic(name="good/pkg", kind="package", ecosystem="Packagist", version="1.0.0")
    bad_pkg = Topic(name="bad/pkg", kind="package", ecosystem="Packagist", version="1.0.0")
    bad_custom = Topic(name="bad custom topic", kind="custom")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.osv.dev":
            body = json.loads(request.content)
            if body["package"]["name"] == "bad/pkg":
                return httpx.Response(500, json={"error": "boom"})
            return httpx.Response(
                200,
                json={
                    "vulns": [
                        {
                            "id": "GHSA-good",
                            "summary": "s",
                            "details": "d",
                            "published": "2026-09-01T00:00:00Z",
                        }
                    ]
                },
            )
        if request.url.host == "services.nvd.nist.gov":
            raise httpx.ConnectTimeout("timed out", request=request)
        raise AssertionError(f"unexpected host {request.url.host}")

    client = SafeClient(transport=httpx.MockTransport(handler))

    advisories, failures = gather([bad_pkg, bad_custom, good_pkg], client)

    assert [a.id for a in advisories] == ["GHSA-good"]
    assert len(failures) == 2
    assert any("bad/pkg" in f and "osv" in f for f in failures)
    assert any("bad custom topic" in f and "nvd" in f for f in failures)


def test_gather_dedupes_by_id_and_caps_at_30_per_topic():
    def handler(request: httpx.Request) -> httpx.Response:
        vulns = [
            {
                "id": f"GHSA-{i:03d}",
                "summary": "s",
                "details": "d",
                "published": f"2026-09-{(i % 28) + 1:02d}T00:00:00Z",
            }
            for i in range(35)
        ]
        # Duplicate the first one to test dedup.
        vulns.append(dict(vulns[0]))
        return httpx.Response(200, json={"vulns": vulns})

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="big/pkg", kind="package", ecosystem="Packagist", version="1.0.0")

    advisories, failures = gather([topic], client)

    assert failures == []
    ids = [a.id for a in advisories]
    assert len(ids) == len(set(ids))
    assert len(advisories) <= 30


def test_gather_orders_advisories_newest_first():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-old",
                        "summary": "s",
                        "details": "d",
                        "published": "2026-01-01T00:00:00Z",
                    },
                    {
                        "id": "GHSA-new",
                        "summary": "s",
                        "details": "d",
                        "published": "2026-09-01T00:00:00Z",
                    },
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="pkg", kind="package", ecosystem="PyPI", version=None)

    advisories, failures = gather([topic], client)

    assert failures == []
    assert [a.id for a in advisories] == ["GHSA-new", "GHSA-old"]


def test_details_truncated_to_4000_chars():
    long_details = "x" * 5000

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-long",
                        "summary": "s",
                        "details": long_details,
                        "published": "2026-09-01T00:00:00Z",
                    }
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="pkg", kind="package", ecosystem="PyPI", version=None)

    advisories = fetch_osv(client, topic)
    assert len(advisories[0].details) == 4000


# --- hostile/malformed responses must never crash gather ---------------------


def test_osv_vulns_with_non_dict_items_are_skipped_not_crashed():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulns": [
                    "not-a-dict",
                    123,
                    None,
                    {
                        "id": "GHSA-good",
                        "summary": "s",
                        "details": "d",
                        "published": "2026-09-01T00:00:00Z",
                    },
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="pkg", kind="package", ecosystem="PyPI", version=None)

    advisories = fetch_osv(client, topic)
    assert [a.id for a in advisories] == ["GHSA-good"]


def test_osv_vuln_missing_or_wrong_typed_id_is_skipped():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {"summary": "no id field"},
                    {"id": 12345, "summary": "id is an int, not a string"},
                    {"id": None, "summary": "id is null"},
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="pkg", kind="package", ecosystem="PyPI", version=None)

    advisories = fetch_osv(client, topic)
    assert advisories == []


def test_osv_vuln_wrong_typed_fields_do_not_crash():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-weird",
                        "summary": 42,
                        "details": ["not", "a", "string"],
                        "published": {"not": "a string"},
                        "severity": "not-a-list",
                        "database_specific": "not-a-dict",
                    }
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="pkg", kind="package", ecosystem="PyPI", version=None)

    advisories = fetch_osv(client, topic)
    assert [a.id for a in advisories] == ["GHSA-weird"]
    assert advisories[0].summary == ""
    assert advisories[0].details == ""
    assert advisories[0].published is None
    assert advisories[0].severity is None


def test_osv_top_level_json_list_is_an_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=["unexpected", "top-level", "list"])

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="pkg", kind="package", ecosystem="PyPI", version=None)

    with pytest.raises(ValueError, match="unexpected response shape"):
        fetch_osv(client, topic)


def test_osv_top_level_json_string_is_an_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json="unexpected top-level string")

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="pkg", kind="package", ecosystem="PyPI", version=None)

    with pytest.raises(ValueError, match="unexpected response shape"):
        fetch_osv(client, topic)


def test_nvd_item_with_string_cve_is_skipped_not_crashed():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    "not-a-dict",
                    {"cve": "not-a-dict-either"},
                    {"cve": ["also", "not", "a", "dict"]},
                    {
                        "cve": {
                            "id": "CVE-2026-good",
                            "published": "2026-09-01T00:00:00.000",
                            "descriptions": [{"lang": "en", "value": "desc"}],
                        }
                    },
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="custom topic", kind="custom")

    advisories = fetch_nvd(client, topic)
    assert [a.id for a in advisories] == ["CVE-2026-good"]


def test_nvd_descriptions_and_metrics_wrong_types_do_not_crash():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2026-weird",
                            "published": "2026-09-01T00:00:00.000",
                            "descriptions": "not-a-list",
                            "metrics": "not-a-dict",
                        }
                    },
                    {
                        "cve": {
                            "id": "CVE-2026-weird-2",
                            "published": "2026-09-01T00:00:00.000",
                            "descriptions": ["not-a-dict-item"],
                            "metrics": {"cvssMetricV31": "not-a-list"},
                        }
                    },
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="custom topic", kind="custom")

    advisories = fetch_nvd(client, topic)
    assert {a.id for a in advisories} == {"CVE-2026-weird", "CVE-2026-weird-2"}
    for advisory in advisories:
        assert advisory.summary == ""
        assert advisory.severity is None


def test_nvd_top_level_json_list_is_an_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=["unexpected", "top-level", "list"])

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="custom topic", kind="custom")

    with pytest.raises(ValueError, match="unexpected response shape"):
        fetch_nvd(client, topic)


def test_nvd_top_level_json_string_is_an_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json="unexpected top-level string")

    client = SafeClient(transport=httpx.MockTransport(handler))
    topic = Topic(name="custom topic", kind="custom")

    with pytest.raises(ValueError, match="unexpected response shape"):
        fetch_nvd(client, topic)


def test_gather_survives_hostile_response_and_keeps_other_topics():
    hostile_pkg = Topic(name="hostile/pkg", kind="package", ecosystem="Packagist", version="1.0.0")
    good_pkg = Topic(name="good/pkg", kind="package", ecosystem="Packagist", version="1.0.0")

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["package"]["name"] == "hostile/pkg":
            # A response shaped to try to break naive `.get()` chaining.
            return httpx.Response(200, json={"vulns": ["not-a-dict", 123, None, {"no": "id"}]})
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-good",
                        "summary": "s",
                        "details": "d",
                        "published": "2026-09-01T00:00:00Z",
                    }
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))

    advisories, failures = gather([hostile_pkg, good_pkg], client)

    # The hostile topic yields zero advisories (all items malformed) but must not raise, and
    # the good topic's result must still come through.
    assert [a.id for a in advisories] == ["GHSA-good"]
    assert failures == []


# --- response body size cap ---------------------------------------------------


def test_oversized_response_is_rejected_and_other_topics_continue():
    good_pkg = Topic(name="good/pkg", kind="package", ecosystem="Packagist", version="1.0.0")
    huge_pkg = Topic(name="huge/pkg", kind="package", ecosystem="Packagist", version="1.0.0")

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["package"]["name"] == "huge/pkg":
            # A body whose real byte size exceeds the cap, regardless of any Content-Length
            # header httpx itself computes -- the point is that _read_capped() aborts as soon
            # as more than the cap has actually streamed in.
            payload = "x" * _OVERSIZED_BYTES
            return httpx.Response(200, content=payload.encode())
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-good",
                        "summary": "s",
                        "details": "d",
                        "published": "2026-09-01T00:00:00Z",
                    }
                ]
            },
        )

    client = SafeClient(transport=httpx.MockTransport(handler))

    advisories, failures = gather([huge_pkg, good_pkg], client)

    assert [a.id for a in advisories] == ["GHSA-good"]
    assert len(failures) == 1
    assert "huge/pkg" in failures[0] and "osv" in failures[0]


def test_get_json_rejects_oversized_response_directly():
    def handler(request: httpx.Request) -> httpx.Response:
        payload = "x" * _OVERSIZED_BYTES
        return httpx.Response(200, content=payload.encode())

    client = SafeClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ValueError):
        client.get_json("https://services.nvd.nist.gov/rest/json/cves/2.0")


# --- host-check edge cases -----------------------------------------------------


def test_subdomain_suffix_host_is_rejected():
    c = SafeClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    with pytest.raises(ValueError):
        c.get_json("https://api.osv.dev.evil.com/x")


def test_userinfo_host_trick_is_rejected():
    c = SafeClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    with pytest.raises(ValueError):
        c.get_json("https://api.osv.dev@evil.com/x")


def test_non_default_port_is_rejected():
    c = SafeClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    with pytest.raises(ValueError):
        c.get_json("https://api.osv.dev:9999/x")


def test_uppercase_host_is_accepted_case_insensitively():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    c = SafeClient(transport=httpx.MockTransport(handler))
    result = c.get_json("https://API.OSV.DEV/v1/query")
    assert result == {"ok": True}


# --- a non-dict top-level response is a recorded failure, not "zero results" -----------


@pytest.mark.parametrize("payload", [["a", "list"], "a string", 42])
def test_gather_records_unexpected_response_shape_as_failure(payload):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    client = SafeClient(transport=httpx.MockTransport(handler))
    pkg = Topic(name="pkg", kind="package", ecosystem="PyPI", version=None)
    custom = Topic(name="custom topic", kind="custom")
    advisories, failures = gather([pkg, custom], client)
    assert advisories == []
    assert failures == [
        "pkg: osv failed (unexpected response shape)",
        "custom topic: nvd failed (unexpected response shape)",
    ]


def test_conftest_forbids_real_network_safeclient():
    from conftest import RealNetworkInTest

    with pytest.raises(RealNetworkInTest):
        SafeClient()
    SafeClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))).close()


async def test_run_research_without_client_hits_the_guard(tmp_path, monkeypatch):
    """Belt and braces: run_research's own default client construction is covered by the guard too."""
    from conftest import RealNetworkInTest

    from sastrike.config import load_config
    from sastrike.research.run import run_research

    cfg, models_cfg, settings = load_config()
    cfg.kb_dir = str(tmp_path / "kb")
    with pytest.raises(RealNetworkInTest):
        await run_research(cfg, models_cfg, settings, [Topic(name="x", kind="custom")],
                           confirm=lambda e, n: pytest.fail("must not get this far"))
