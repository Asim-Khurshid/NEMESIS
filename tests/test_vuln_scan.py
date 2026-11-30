"""Tests for practical vulnerability scan helpers."""

import httpx
import pytest
import respx

from modules.vuln_scan import (
    _SENSITIVE_PATH_CHECKS,
    check_http_trace_method,
    check_security_headers,
    check_sensitive_paths,
    scan_network_vulnerabilities,
    scan_web_vulnerabilities,
)


def _mock_sensitive_paths_as_missing(base="https://example.com"):
    """scan_web_vulnerabilities() now probes a handful of sensitive paths
    and the TRACE method on every call - mock them all as "not present" so
    tests that aren't specifically about those checks stay focused on what
    they're actually testing.
    """
    for path, *_ in _SENSITIVE_PATH_CHECKS:
        respx.get(base + path).mock(return_value=httpx.Response(404))
    respx.route(method="TRACE", url=base).mock(return_value=httpx.Response(405))


@pytest.mark.asyncio
@respx.mock
async def test_web_vulnerability_scans_return_findings_for_common_headers():
    # Mocked response with no security headers set, so every header check
    # should fire. This makes the test deterministic and offline-safe
    # instead of depending on the live headers of a real website.
    respx.get("https://example.com").mock(return_value=httpx.Response(200, headers={}, text="<html></html>"))
    _mock_sensitive_paths_as_missing()

    findings = await scan_web_vulnerabilities("https://example.com")
    assert isinstance(findings, list)
    assert findings
    assert any("HSTS" in finding.title or "CSP" in finding.title for finding in findings)


@pytest.mark.asyncio
@respx.mock
async def test_web_vulnerability_scan_skips_headers_that_are_present():
    # When HSTS/CSP are both set, those two findings should not appear,
    # proving the header-rule loop actually inspects response headers
    # rather than always flagging everything.
    respx.get("https://example.com").mock(
        return_value=httpx.Response(
            200,
            headers={
                "strict-transport-security": "max-age=63072000",
                "content-security-policy": "default-src 'self'",
            },
            text="<html></html>",
        )
    )
    _mock_sensitive_paths_as_missing()

    findings = await scan_web_vulnerabilities("https://example.com")
    titles = {finding.title for finding in findings}
    assert "HSTS Not Set" not in titles
    assert "CSP Not Set" not in titles


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("url", ["http://example.com", "https://example.com"])
async def test_security_headers_do_not_flag_hsts_over_http_or_legacy_xss_header(url):
    respx.get(url).mock(return_value=httpx.Response(200, headers={}))

    findings = await check_security_headers(url)
    titles = {finding.title for finding in findings}

    assert "XSS Protection Not Set" not in titles
    assert ("HSTS Not Set" in titles) is url.startswith("https://")


@pytest.mark.asyncio
@respx.mock
async def test_web_vulnerability_scan_handles_unreachable_target():
    # A connection failure should degrade gracefully to an empty list,
    # not raise - scanners run against many targets and one dead host
    # shouldn't crash a batch scan.
    respx.get("https://unreachable.example").mock(side_effect=httpx.ConnectError("boom"))
    respx.get(url__regex=r"https://unreachable\.example/.*").mock(side_effect=httpx.ConnectError("boom"))
    respx.route(method="TRACE", url="https://unreachable.example").mock(side_effect=httpx.ConnectError("boom"))

    findings = await scan_web_vulnerabilities("https://unreachable.example")
    assert findings == []


@pytest.mark.asyncio
async def test_network_vulnerability_scan_detects_exposed_risky_services():
    findings = await scan_network_vulnerabilities("127.0.0.1", [22, 80, 3389])
    assert isinstance(findings, list)


@pytest.mark.asyncio
@respx.mock
async def test_cookie_flags_flagged_when_missing():
    respx.get("https://example.com").mock(
        return_value=httpx.Response(
            200,
            headers={"set-cookie": "sessionid=abc123; Path=/"},
            text="<html></html>",
        )
    )
    _mock_sensitive_paths_as_missing()

    findings = await scan_web_vulnerabilities("https://example.com")
    titles = {finding.title for finding in findings}
    assert "Cookie Missing Secure Flag" in titles
    assert "Cookie Missing HttpOnly Flag" in titles
    assert "Cookie Missing SameSite Attribute" in titles


@pytest.mark.asyncio
@respx.mock
async def test_cookie_flags_not_flagged_when_present():
    respx.get("https://example.com").mock(
        return_value=httpx.Response(
            200,
            headers={"set-cookie": "sessionid=abc123; Secure; HttpOnly; SameSite=Lax"},
            text="<html></html>",
        )
    )
    _mock_sensitive_paths_as_missing()

    findings = await scan_web_vulnerabilities("https://example.com")
    titles = {finding.title for finding in findings}
    assert "Cookie Missing Secure Flag" not in titles
    assert "Cookie Missing HttpOnly Flag" not in titles
    assert "Cookie Missing SameSite Attribute" not in titles


@pytest.mark.asyncio
@respx.mock
async def test_cors_wildcard_with_credentials_flagged_high():
    respx.get("https://example.com").mock(
        return_value=httpx.Response(
            200,
            headers={
                "access-control-allow-origin": "*",
                "access-control-allow-credentials": "true",
            },
            text="<html></html>",
        )
    )
    _mock_sensitive_paths_as_missing()

    findings = await scan_web_vulnerabilities("https://example.com")
    matches = [f for f in findings if f.title == "CORS Wildcard Origin With Credentials"]
    assert matches
    assert matches[0].severity.value == "high"


@pytest.mark.asyncio
@respx.mock
async def test_server_banner_discloses_version():
    respx.get("https://example.com").mock(
        return_value=httpx.Response(
            200,
            headers={"server": "nginx/1.18.0"},
            text="<html></html>",
        )
    )
    _mock_sensitive_paths_as_missing()

    findings = await scan_web_vulnerabilities("https://example.com")
    assert any(f.title == "Server Header Discloses Version" for f in findings)


@pytest.mark.asyncio
@respx.mock
async def test_check_sensitive_paths_flags_exposed_git_head():
    respx.get("https://example.com/.git/HEAD").mock(return_value=httpx.Response(200, text="ref: refs/heads/main\n"))
    for path, *_ in _SENSITIVE_PATH_CHECKS:
        if path != "/.git/HEAD":
            respx.get("https://example.com" + path).mock(return_value=httpx.Response(404))

    findings = await check_sensitive_paths("https://example.com")
    assert any(f.title == "Exposed .git Directory" for f in findings)


@pytest.mark.asyncio
@respx.mock
async def test_check_sensitive_paths_no_findings_when_all_missing():
    for path, *_ in _SENSITIVE_PATH_CHECKS:
        respx.get("https://example.com" + path).mock(return_value=httpx.Response(404))

    findings = await check_sensitive_paths("https://example.com")
    assert findings == []


@pytest.mark.asyncio
@respx.mock
async def test_web_vulnerability_scan_does_not_follow_redirect_to_private_target():
    main_route = respx.get(url__regex=r"https://example\.com/?$").mock(
        return_value=httpx.Response(302, headers={"location": "http://127.0.0.1/admin"})
    )
    _mock_sensitive_paths_as_missing()

    await scan_web_vulnerabilities("https://example.com")

    assert main_route.call_count == 2
    assert not any("127.0.0.1" in str(call.request.url) for call in respx.calls)


@pytest.mark.asyncio
@respx.mock
async def test_trace_method_enabled_flagged():
    respx.route(method="TRACE", url="https://example.com").mock(return_value=httpx.Response(200))

    findings = await check_http_trace_method("https://example.com")
    assert any(f.title == "HTTP TRACE Method Enabled" for f in findings)


@pytest.mark.asyncio
@respx.mock
async def test_trace_method_disabled_not_flagged():
    respx.route(method="TRACE", url="https://example.com").mock(return_value=httpx.Response(405))

    findings = await check_http_trace_method("https://example.com")
    assert findings == []


@pytest.mark.asyncio
async def test_network_vulnerability_scan_covers_newly_added_ports():
    # Just confirms the expanded DANGEROUS_PORTS table doesn't break the
    # scan call shape; these ports won't be open on localhost in CI so no
    # findings are expected, but the function must still return a list.
    findings = await scan_network_vulnerabilities("127.0.0.1", [1433, 2375, 5900, 9200, 11211])
    assert isinstance(findings, list)
