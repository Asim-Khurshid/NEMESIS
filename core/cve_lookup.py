"""
NEMESIS-CLI CVE Lookup
=======================
Read-only lookup of published CVE advisories for technologies detected by
`modules/techdetect.py`, against the public NVD CVE API 2.0
(https://nvd.nist.gov/developers/vulnerabilities).

This is informational only: it surfaces "this version has known, published
CVEs" the same way the Nuclei integration does with its template matches -
it never generates exploit code, proof-of-concept payloads, or attack
guidance. Callers decide what to do with the advisory list (show it,
include it in a report, etc).
"""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from utils.config import NemesisConfig
from utils.logger import get_logger
from utils.resilience import TokenBucketRateLimiter

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

logger = get_logger()


@dataclass
class CveAdvisory:
    """One published CVE advisory, as returned by NVD."""

    cve_id: str
    summary: str
    severity: str | None = None  # CRITICAL / HIGH / MEDIUM / LOW, if NVD scored it
    cvss_score: float | None = None
    published: str | None = None
    references: list[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"https://nvd.nist.gov/vuln/detail/{self.cve_id}"


def _parse_cve_item(item: dict) -> CveAdvisory | None:
    """Parse one entry from NVD API 2.0's `vulnerabilities[].cve` shape."""
    cve = item.get("cve", {})
    cve_id = cve.get("id")
    if not cve_id:
        return None

    descriptions = cve.get("descriptions", [])
    summary = next((d["value"] for d in descriptions if d.get("lang") == "en"), None) or (
        descriptions[0]["value"] if descriptions else "No description available."
    )

    severity = None
    score = None
    metrics = cve.get("metrics", {})
    # Prefer the newest CVSS version available (3.1 > 3.0 > 2.0).
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            cvss_data = entries[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            severity = entries[0].get("baseSeverity") or cvss_data.get("baseSeverity")
            break

    references = [r.get("url") for r in cve.get("references", []) if r.get("url")][:5]

    return CveAdvisory(
        cve_id=cve_id,
        summary=summary.strip(),
        severity=severity,
        cvss_score=score,
        published=cve.get("published"),
        references=references,
    )


async def _query_nvd(
    client: httpx.AsyncClient,
    keyword: str,
    *,
    api_key: str | None,
    max_results: int,
    timeout: float,
) -> list[CveAdvisory]:
    """Single NVD keyword-search call. Best-effort: degrades to an empty
    list on any network/parsing failure rather than raising, same contract
    as `modules/vuln_scan.py`'s checks."""
    headers = {"apiKey": api_key} if api_key else {}
    params = {"keywordSearch": keyword, "resultsPerPage": max_results}
    try:
        response = await client.get(NVD_API_URL, params=params, headers=headers, timeout=timeout)
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as e:
        logger.warning(f"NVD CVE lookup failed for {keyword!r}: {e}")
        return []

    advisories = []
    for item in data.get("vulnerabilities", []):
        advisory = _parse_cve_item(item)
        if advisory:
            advisories.append(advisory)
    return advisories


async def lookup_cves_for_technologies(technologies: list, config: NemesisConfig) -> dict[str, list[CveAdvisory]]:
    """
    Look up published CVEs for each detected technology that has a version
    string (an unversioned product name produces too many irrelevant
    results to be useful). Rate-limited to stay within NVD's public,
    unauthenticated quota.

    Args:
        technologies: list of `modules.techdetect.Technology` (duck-typed:
            needs `.name` and `.version` attributes).
        config: loaded NemesisConfig (uses `config.cve`).

    Returns:
        {technology_name: [CveAdvisory, ...]} - only technologies that
        actually returned results are included.
    """
    if not config.cve.enabled:
        return {}

    versioned = [t for t in technologies if getattr(t, "version", None)]
    if not versioned:
        return {}

    rate_limiter = TokenBucketRateLimiter(rate=config.cve.rate_limit_per_30s / 30.0, burst=1)
    results: dict[str, list[CveAdvisory]] = {}

    async with httpx.AsyncClient() as client:
        for tech in versioned:
            keyword = f"{tech.name} {tech.version}".strip()
            async with rate_limiter:
                advisories = await _query_nvd(
                    client,
                    keyword,
                    api_key=config.cve.api_key,
                    max_results=config.cve.max_results_per_technology,
                    timeout=config.cve.request_timeout,
                )
            if advisories:
                results[tech.name] = advisories

    return results
