"""Tests for core/cve_lookup.py (NVD CVE advisory lookup)."""

from dataclasses import dataclass

import httpx
import pytest
import respx

from core.cve_lookup import NVD_API_URL, _parse_cve_item, lookup_cves_for_technologies
from utils.config import NemesisConfig


@dataclass
class _Tech:
    name: str
    version: str | None = None


NVD_SAMPLE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-41773",
                "descriptions": [{"lang": "en", "value": "Path traversal in Apache HTTP Server 2.4.49."}],
                "published": "2021-10-05T00:00:00.000",
                "metrics": {
                    "cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}, "baseSeverity": "HIGH"}]
                },
                "references": [{"url": "https://httpd.apache.org/security/vulnerabilities_24.html"}],
            }
        }
    ]
}


def test_parse_cve_item_extracts_core_fields():
    advisory = _parse_cve_item(NVD_SAMPLE["vulnerabilities"][0])
    assert advisory.cve_id == "CVE-2021-41773"
    assert advisory.severity == "HIGH"
    assert advisory.cvss_score == 7.5
    assert "Path traversal" in advisory.summary
    assert advisory.url.endswith("CVE-2021-41773")


def test_parse_cve_item_returns_none_without_id():
    assert _parse_cve_item({"cve": {}}) is None


@pytest.mark.asyncio
@respx.mock
async def test_lookup_cves_for_technologies_queries_only_versioned_techs():
    route = respx.get(NVD_API_URL).mock(return_value=httpx.Response(200, json=NVD_SAMPLE))

    technologies = [_Tech(name="Apache", version="2.4.49"), _Tech(name="React", version=None)]
    config = NemesisConfig()

    results = await lookup_cves_for_technologies(technologies, config)

    assert route.call_count == 1  # only the versioned technology was queried
    assert "Apache" in results
    assert results["Apache"][0].cve_id == "CVE-2021-41773"


@pytest.mark.asyncio
async def test_lookup_cves_for_technologies_skips_when_disabled():
    config = NemesisConfig()
    config.cve.enabled = False
    technologies = [_Tech(name="Apache", version="2.4.49")]
    assert await lookup_cves_for_technologies(technologies, config) == {}


@pytest.mark.asyncio
async def test_lookup_cves_for_technologies_empty_without_versions():
    config = NemesisConfig()
    technologies = [_Tech(name="React", version=None)]
    assert await lookup_cves_for_technologies(technologies, config) == {}


@pytest.mark.asyncio
@respx.mock
async def test_lookup_cves_degrades_gracefully_on_network_failure():
    respx.get(NVD_API_URL).mock(side_effect=httpx.ConnectError("boom"))
    technologies = [_Tech(name="Apache", version="2.4.49")]
    config = NemesisConfig()
    assert await lookup_cves_for_technologies(technologies, config) == {}


@pytest.mark.asyncio
@respx.mock
async def test_lookup_cves_handles_no_results():
    respx.get(NVD_API_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    technologies = [_Tech(name="SomeObscureThing", version="9.9.9")]
    config = NemesisConfig()
    assert await lookup_cves_for_technologies(technologies, config) == {}
