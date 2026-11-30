"""
NEMESIS-CLI Vulnerability Scanning Module
======================================
Practical vulnerability detection capabilities.

This module performs focused, low-noise checks for common web and network
misconfigurations. It intentionally avoids risky or destructive probes while
still providing useful findings that can be surfaced in the CLI and dashboard.
"""

import socket
from urllib.parse import urlparse

import httpx

from models.finding import Finding, Severity

# cwe_id/impact/likelihood/references give each network finding the same
# full write-up as the web checks above, instead of just a title+severity.
DANGEROUS_PORTS: dict[int, dict] = {
    21: dict(title="FTP exposed", severity=Severity.MEDIUM, cwe_id="CWE-200",
             impact="Plain FTP sends credentials and data unencrypted and often allows anonymous access.",
             likelihood="Medium — depends on whether anonymous/weak-credential login is accepted.",
             references=["https://owasp.org/www-community/vulnerabilities/Unencrypted_communications"]),
    23: dict(title="Telnet exposed", severity=Severity.HIGH, cwe_id="CWE-319",
             impact="Telnet transmits credentials and session data unencrypted, letting a network observer "
             "capture logins.",
             likelihood="High if reachable and in active use.",
             references=["https://owasp.org/www-community/vulnerabilities/Unencrypted_communications"]),
    25: dict(title="SMTP relay exposure", severity=Severity.LOW, cwe_id="CWE-200",
             impact="An open relay can be abused to send spam/phishing that appears to originate from this "
             "infrastructure.",
             likelihood="Low to Medium — most modern MTAs reject open relaying by default.",
             references=["https://www.spamhaus.org/resource-hub/email-security/open-mail-relays-explained/"]),
    80: dict(title="Unencrypted HTTP service", severity=Severity.MEDIUM, cwe_id="CWE-319",
             impact="Traffic to this service (including any submitted credentials or session cookies) is sent "
             "unencrypted and can be intercepted or modified in transit.",
             likelihood="Medium — requires a network position between the client and this host.",
             references=["https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security"]),
    139: dict(title="NetBIOS exposed", severity=Severity.MEDIUM, cwe_id="CWE-200",
             impact="NetBIOS can leak hostnames, usernames, and share information, and has a history of "
             "exploitable implementation flaws.",
             likelihood="Medium — mainly useful for reconnaissance unless combined with other SMB weaknesses.",
             references=["https://attack.mitre.org/techniques/T1021/002/"]),
    161: dict(title="SNMP exposed", severity=Severity.MEDIUM, cwe_id="CWE-200",
             impact="SNMP with default/weak community strings (e.g. 'public') can disclose device "
             "configuration and, for writable community strings, allow reconfiguration.",
             likelihood="Medium — depends on whether default/guessable community strings are still in use.",
             references=["https://www.cisa.gov/news-events/alerts"]),
    445: dict(title="SMB exposed", severity=Severity.MEDIUM, cwe_id="CWE-200",
             impact="Internet-exposed SMB has been a vector for major worms (EternalBlue/WannaCry) and can "
             "allow null-session enumeration if misconfigured.",
             likelihood="Depends on patch level and configuration.",
             references=["https://attack.mitre.org/techniques/T1021/002/"]),
    1433: dict(title="MSSQL exposed", severity=Severity.MEDIUM, cwe_id="CWE-306",
             impact="An internet-reachable SQL Server instance is a target for credential brute-forcing and, "
             "if weakly configured, direct unauthenticated access to stored data.",
             likelihood="Medium — depends on authentication strength and whether sa/default accounts are active.",
             references=["https://learn.microsoft.com/en-us/sql/relational-databases/security/"]),
    2375: dict(title="Docker API exposed without TLS", severity=Severity.CRITICAL, cwe_id="CWE-306",
             impact="An unauthenticated Docker API grants full control of the host's containers, which "
             "typically allows mounting the host filesystem and achieving full remote code execution on "
             "the host.",
             likelihood="High — this is routinely mass-exploited by botnets scanning for exactly this "
             "misconfiguration.",
             references=["https://docs.docker.com/engine/security/protect-access/"]),
    3306: dict(title="MySQL exposed", severity=Severity.MEDIUM, cwe_id="CWE-306",
             impact="An internet-reachable MySQL instance is a target for credential brute-forcing and, if "
             "weakly configured, direct access to stored data.",
             likelihood="Medium — depends on authentication strength and bind-address restrictions.",
             references=["https://dev.mysql.com/doc/refman/8.0/en/security-guidelines.html"]),
    3389: dict(title="RDP exposed", severity=Severity.HIGH, cwe_id="CWE-200",
             impact="Internet-facing RDP is a common ransomware entry point via brute-forcing and has been hit "
             "by critical pre-auth RCE vulnerabilities (e.g. BlueKeep/CVE-2019-0708) on unpatched hosts.",
             likelihood="Medium to High — one of the most frequently brute-forced/scanned services on the "
             "internet.",
             references=["https://nvd.nist.gov/vuln/detail/CVE-2019-0708"]),
    5432: dict(title="PostgreSQL exposed", severity=Severity.MEDIUM, cwe_id="CWE-306",
             impact="An internet-reachable PostgreSQL instance is a target for credential brute-forcing and, "
             "if weakly configured, direct access to stored data.",
             likelihood="Medium — depends on authentication strength (pg_hba.conf) and bind-address "
             "restrictions.",
             references=["https://www.postgresql.org/docs/current/auth-pg-hba-conf.html"]),
    5900: dict(title="VNC exposed", severity=Severity.HIGH, cwe_id="CWE-306",
             impact="VNC often uses weak or no authentication; an exposed instance can grant full remote "
             "desktop control of the host.",
             likelihood="Medium to High — VNC is commonly found with weak/default passwords or none at all.",
             references=["https://attack.mitre.org/techniques/T1021/005/"]),
    6379: dict(title="Redis exposed without validation", severity=Severity.HIGH, cwe_id="CWE-306",
             impact="Redis has no authentication by default; an exposed instance typically allows full "
             "read/write access to all stored data and, in some configurations, remote code execution.",
             likelihood="High — Redis is routinely mass-scanned for exactly this misconfiguration.",
             references=["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"]),
    8080: dict(title="Proxy or admin interface exposed", severity=Severity.MEDIUM, cwe_id="CWE-200",
             impact="A reachable proxy or admin interface on this port may expose management functionality or "
             "internal services to the internet if not separately authenticated.",
             likelihood="Depends entirely on what is actually listening; needs manual identification.",
             references=["https://owasp.org/www-project-web-security-testing-guide/"]),
    8443: dict(title="Alternative HTTPS service exposed", severity=Severity.LOW, cwe_id=None,
             impact="An additional HTTPS listener increases the attack surface and should be inventoried like "
             "any other exposed service.",
             likelihood="Low on its own — informational unless the service behind it has its own weaknesses.",
             references=[]),
    9200: dict(title="Elasticsearch exposed", severity=Severity.HIGH, cwe_id="CWE-306",
             impact="Elasticsearch has no authentication by default in many deployments; an exposed instance "
             "typically allows reading, modifying, or deleting all indexed data.",
             likelihood="High — unauthenticated Elasticsearch instances are routinely mass-scanned and "
             "scraped.",
             references=["https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-"
                         "setup.html"]),
    11211: dict(title="Memcached exposed", severity=Severity.HIGH, cwe_id="CWE-306",
             impact="Memcached has no authentication by default; an exposed instance can leak cached "
             "application data and has also been abused for massive UDP amplification DDoS attacks.",
             likelihood="High — frequently abused for both data leakage and DDoS reflection.",
             references=["https://www.cisa.gov/news-events/alerts/2018/03/01/memcached-vulnerability"]),
    27017: dict(title="MongoDB exposed", severity=Severity.HIGH, cwe_id="CWE-306",
             impact="Older/misconfigured MongoDB instances bind to all interfaces with authentication "
             "disabled by default, exposing all stored data to anyone who can reach the port.",
             likelihood="High if authentication/bind-IP restrictions were never configured.",
             references=["https://www.mongodb.com/docs/manual/administration/security-checklist/"]),
}

# Paths that commonly leak source control, secrets, or framework internals
# when accidentally deployed to a web root. Each check is a single,
# low-noise GET - never a brute-force wordlist (that's dirbrute's job).
# cwe_id/impact/likelihood/references give the report a full write-up per
# finding instead of just a title/description/remediation.
_SENSITIVE_PATH_CHECKS: tuple[tuple[str, str, Severity, str, str, str, str, str, tuple[str, ...]], ...] = (
    (
        "/.git/HEAD",
        "Exposed .git Directory",
        Severity.HIGH,
        "A .git repository is exposed, which can let an attacker reconstruct the full source tree and history.",
        "Remove the .git directory from the web root or block access to it at the web server/reverse proxy level.",
        "CWE-538",
        "An attacker can pull the full .git directory (via tools like git-dumper) and reconstruct the "
        "application's source code, commit history, and any secrets ever committed, even if later removed.",
        "High — this is a fully automated, zero-interaction extraction once the path is confirmed accessible.",
        ("https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
         "02-Configuration_and_Deployment_Management_Testing/02-Test_Application_Platform_Configuration",),
    ),
    (
        "/.env",
        "Exposed .env File",
        Severity.CRITICAL,
        "A .env file is accessible, which commonly contains database credentials, API keys, and other secrets.",
        "Remove .env from the web root and ensure it is excluded from deployment artifacts and web server serving.",
        "CWE-538",
        "A readable .env file routinely hands over database passwords, third-party API keys, and signing "
        "secrets in one request, which can lead directly to full data-store compromise or account takeover.",
        "High — the file is served as-is; no further exploitation step is required once it is reachable.",
        ("https://cwe.mitre.org/data/definitions/538.html",),
    ),
    (
        "/.aws/credentials",
        "Exposed AWS Credentials File",
        Severity.CRITICAL,
        "An AWS credentials file appears to be web-accessible, which can expose cloud account access keys.",
        "Remove the file from the web root immediately and rotate any exposed AWS credentials.",
        "CWE-522",
        "Valid AWS access/secret keys grant whatever permissions the associated IAM identity has, which can "
        "range from reading private S3 buckets to full account takeover depending on the key's policy.",
        "High — the keys are usable immediately with the standard AWS CLI/SDK once retrieved.",
        ("https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",),
    ),
    (
        "/wp-config.php.bak",
        "Exposed WordPress Config Backup",
        Severity.HIGH,
        "A backup of wp-config.php is accessible, which commonly contains database credentials and secret keys.",
        "Remove backup/editor-swap files from the web root and avoid leaving them after edits.",
        "CWE-530",
        "wp-config.php contains the WordPress database username/password and secret authentication keys; "
        "exposure of a backup copy gives an attacker direct database access or the ability to forge session cookies.",
        "Medium — depends on whether a stray backup/editor-swap file of this name was ever left in the web root.",
        ("https://cwe.mitre.org/data/definitions/530.html",),
    ),
)

# Cookie attributes that should be present on session-style cookies.
_COOKIE_FLAG_CHECKS: tuple[tuple[str, str, Severity, str, str, str, str, tuple[str, ...]], ...] = (
    (
        "secure",
        "Cookie Missing Secure Flag",
        Severity.MEDIUM,
        "Set the Secure attribute so the cookie is only sent over HTTPS.",
        "CWE-614",
        "Without Secure, the cookie can be sent over a plain HTTP connection (e.g. a mixed-content page or an "
        "HTTP fallback), letting a network attacker on the same path intercept it.",
        "Medium — requires the cookie to actually traverse an HTTP (non-TLS) connection at some point, and an "
        "attacker positioned to observe that traffic.",
        ("https://owasp.org/www-community/controls/SecureCookieAttribute",),
    ),
    (
        "httponly",
        "Cookie Missing HttpOnly Flag",
        Severity.MEDIUM,
        "Set the HttpOnly attribute so the cookie cannot be read via client-side JavaScript (mitigates XSS cookie theft).",
        "CWE-1004",
        "If any XSS vulnerability exists elsewhere on this origin, injected JavaScript can read this cookie via "
        "document.cookie and exfiltrate it, enabling session hijacking.",
        "Low to Medium — exploitable only in combination with a separate XSS flaw on the same origin.",
        ("https://cwe.mitre.org/data/definitions/1004.html",),
    ),
    (
        "samesite",
        "Cookie Missing SameSite Attribute",
        Severity.LOW,
        "Set SameSite=Lax or SameSite=Strict to reduce CSRF exposure.",
        "CWE-352",
        "Without SameSite, this cookie is attached to cross-site requests, which can be leveraged by a "
        "CSRF attack if no other anti-CSRF control (e.g. a token) is in place.",
        "Low to Medium — depends entirely on whether a separate CSRF-token defense already covers this cookie's "
        "endpoints.",
        ("https://owasp.org/www-community/attacks/csrf", "https://cwe.mitre.org/data/definitions/352.html"),
    ),
)


def _build_finding(
    title: str,
    description: str,
    severity: Severity,
    asset: str,
    category: str,
    remediation: str,
    *,
    cwe_id: str | None = None,
    impact: str | None = None,
    likelihood: str | None = None,
    evidence_snippets: list[str] | None = None,
    references: list[str] | None = None,
) -> Finding:
    """Create a normalized finding instance.

    cwe_id/impact/likelihood/evidence_snippets/references are optional but
    every call site below now supplies them, so a generated report can show
    the full detail (impact, likelihood, CWE, recorded evidence,
    references) for each finding instead of just a title/description/
    remediation with the rest of the finding blank.
    """
    return Finding(
        title=title,
        description=description,
        severity=severity,
        affected_asset=asset,
        category=category,
        remediation=remediation,
        confidence=0.8,
        cwe_id=cwe_id,
        impact=impact,
        likelihood=likelihood,
        evidence_snippets=evidence_snippets or [],
        references=references or [],
    )


async def check_security_headers(url: str, verify_ssl: bool = True) -> list[Finding]:
    """Check HTTP security headers."""
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid URL: {url!r}")

    findings: list[Finding] = []

    async with httpx.AsyncClient(verify=verify_ssl, timeout=10, follow_redirects=False) as client:
        try:
            response = await client.get(url)
        except httpx.HTTPError:
            return findings

        headers = {key.lower(): value for key, value in response.headers.items()}
        header_rules: dict[str, dict] = {}
        if parsed.scheme.lower() == "https":
            header_rules["strict-transport-security"] = dict(
                title="HSTS Not Set",
                severity=Severity.MEDIUM,
                remediation="Enable HSTS via the Strict-Transport-Security header.",
                cwe_id="CWE-319",
                impact="Without HSTS, a visitor's first/every connection can be forced down to plain HTTP by an "
                "on-path attacker (SSL-stripping), exposing session cookies and any transmitted data.",
                likelihood="Medium — requires an active on-path attacker (e.g. on shared/public Wi-Fi), but no "
                "special access to this server is needed.",
                references=[
                    "https://owasp.org/www-project-secure-headers/#http-strict-transport-security-hsts",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
                ],
            )
        header_rules.update(
            {
                "x-frame-options": dict(
                    title="X-Frame-Options Not Set",
                    severity=Severity.LOW,
                    remediation="Add X-Frame-Options to prevent clickjacking.",
                    cwe_id="CWE-1021",
                    impact="An attacker can embed this page in a hidden/disguised frame on a malicious site and "
                    "trick an authenticated visitor into clicking a UI element (clickjacking), triggering an "
                    "unintended action on their behalf.",
                    likelihood="Low to Medium — requires luring an authenticated victim to an attacker-controlled "
                    "page.",
                    references=[
                        "https://owasp.org/www-community/attacks/Clickjacking",
                        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
                    ],
                ),
                "x-content-type-options": dict(
                    title="X-Content-Type-Options Not Set",
                    severity=Severity.LOW,
                    remediation="Add X-Content-Type-Options: nosniff.",
                    cwe_id="CWE-693",
                    impact="Without 'nosniff', some browsers may MIME-sniff the response body and render "
                    "attacker-influenced content (e.g. an uploaded file) as HTML/JS instead of its declared type, "
                    "removing a defense-in-depth layer against content-type confusion.",
                    likelihood="Low — most current browsers already limit sniffing-based exploitation, but this "
                    "still removes a safety net.",
                    references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"],
                ),
                "content-security-policy": dict(
                    title="CSP Not Set",
                    severity=Severity.MEDIUM,
                    remediation="Add a restrictive Content-Security-Policy header.",
                    cwe_id="CWE-693",
                    impact="With no Content-Security-Policy, the browser places no extra restriction on which "
                    "scripts/styles/frames may load, so if an injection flaw (e.g. XSS) exists anywhere on this "
                    "page, there is no CSP-level safety net to contain it.",
                    likelihood="Medium — the real-world impact depends on whether an injection point exists "
                    "elsewhere on the site; CSP is a mitigating control, not the primary vulnerability.",
                    references=[
                        "https://owasp.org/www-community/controls/Content_Security_Policy",
                        "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
                    ],
                ),
            }
        )

        for header_name, rule in header_rules.items():
            if header_name not in headers:
                findings.append(
                    _build_finding(
                        title=rule["title"],
                        description=f"The {header_name.upper()} security header is not set for {url}.",
                        severity=rule["severity"],
                        asset=url,
                        category="Web Security",
                        remediation=rule["remediation"],
                        cwe_id=rule["cwe_id"],
                        impact=rule["impact"],
                        likelihood=rule["likelihood"],
                        references=rule["references"],
                        evidence_snippets=[
                            f"Response headers for GET {url} (status {response.status_code}) did not include "
                            f"a '{header_name}' header."
                        ],
                    )
                )

    return findings


def _check_cookie_flags(response: httpx.Response, url: str) -> list[Finding]:
    """Check Set-Cookie headers (there can be more than one) for missing
    Secure/HttpOnly/SameSite attributes.
    """
    findings: list[Finding] = []
    # httpx.Headers.get_list() returns every occurrence of a (possibly
    # repeated) header, unlike plain dict-style access which only returns
    # the first Set-Cookie value.
    cookie_headers: list[str] = response.headers.get_list("set-cookie")

    for raw_cookie in cookie_headers:
        lowered = raw_cookie.lower()
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        for attribute, title, severity, remediation, cwe_id, impact, likelihood, references in _COOKIE_FLAG_CHECKS:
            if attribute not in lowered:
                findings.append(
                    _build_finding(
                        title=title,
                        description=f"Cookie '{cookie_name}' set by {url} is missing the {attribute} attribute.",
                        severity=severity,
                        asset=url,
                        category="Web Security",
                        remediation=remediation,
                        cwe_id=cwe_id,
                        impact=impact,
                        likelihood=likelihood,
                        references=list(references),
                        evidence_snippets=[f"Set-Cookie header from {url}: {raw_cookie}"],
                    )
                )

    return findings


def _check_cors_misconfiguration(response: httpx.Response, url: str) -> list[Finding]:
    """Flag overly permissive CORS configuration."""
    findings: list[Finding] = []
    allow_origin = response.headers.get("access-control-allow-origin", "")
    allow_credentials = response.headers.get("access-control-allow-credentials", "").lower() == "true"

    if allow_origin == "*" and allow_credentials:
        # Browsers reject this combination, but some backends still send
        # it, which signals a broader CORS-policy mistake worth flagging.
        findings.append(
            _build_finding(
                title="CORS Wildcard Origin With Credentials",
                description=(
                    f"{url} sends 'Access-Control-Allow-Origin: *' together with "
                    "'Access-Control-Allow-Credentials: true', an invalid and unsafe combination."
                ),
                severity=Severity.HIGH,
                asset=url,
                category="Web Security",
                remediation="Reflect a validated allow-list of origins instead of a wildcard when credentials are allowed.",
                cwe_id="CWE-942",
                impact="If a browser or non-browser HTTP client honors this combination, any website could make "
                "credentialed cross-origin requests to this service on a victim's behalf and read the response, "
                "potentially leading to account takeover or data theft.",
                likelihood="Most current browsers reject this exact combination outright, but it still signals a "
                "broader CORS misconfiguration that is worth a manual, targeted-origin test.",
                references=[
                    "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny",
                    "https://portswigger.net/web-security/cors",
                ],
                evidence_snippets=[
                    f"GET {url} responded with Access-Control-Allow-Origin: * and "
                    "Access-Control-Allow-Credentials: true."
                ],
            )
        )
    elif allow_origin == "*":
        findings.append(
            _build_finding(
                title="Permissive CORS Policy",
                description=f"{url} allows cross-origin requests from any origin (Access-Control-Allow-Origin: *).",
                severity=Severity.LOW,
                asset=url,
                category="Web Security",
                remediation="Restrict Access-Control-Allow-Origin to a known allow-list of trusted origins.",
                cwe_id="CWE-942",
                impact="Any website can read this endpoint's response data via a cross-origin request. Since "
                "credentials are not also allowed here, this does not expose cookie-authenticated data, but it "
                "can still leak any sensitive information the response itself contains.",
                likelihood="Low to Medium — depends entirely on whether the response body contains non-public "
                "data.",
                references=["https://portswigger.net/web-security/cors"],
                evidence_snippets=[f"GET {url} responded with Access-Control-Allow-Origin: *."],
            )
        )

    return findings


def _check_server_banner(response: httpx.Response, url: str) -> list[Finding]:
    """Flag verbose Server/X-Powered-By headers that disclose stack/version details."""
    findings: list[Finding] = []
    for header_name in ("server", "x-powered-by"):
        value = response.headers.get(header_name, "")
        if value and any(char.isdigit() for char in value):
            findings.append(
                _build_finding(
                    title=f"{header_name.title()} Header Discloses Version",
                    description=f"{url} sends '{header_name}: {value}', revealing specific software/version details.",
                    severity=Severity.LOW,
                    asset=url,
                    category="Information Disclosure",
                    remediation=f"Suppress or generalize the {header_name} response header at the web server/proxy level.",
                    cwe_id="CWE-200",
                    impact="Disclosing exact software/version information lets an attacker quickly narrow down "
                    "which public exploits or known CVEs may apply to this service, speeding up targeted attacks.",
                    likelihood="Low on its own — this is reconnaissance information rather than a direct "
                    "exploit path, but it materially helps an attacker's targeting.",
                    references=[
                        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_"
                        "Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server"
                    ],
                    evidence_snippets=[f"GET {url} responded with '{header_name}: {value}'."],
                )
            )
    return findings


async def check_sensitive_paths(base_url: str, verify_ssl: bool = True) -> list[Finding]:
    """Probe a small, fixed set of well-known sensitive paths (.git/HEAD,
    .env, etc.) for accidental exposure. Deliberately not a wordlist brute
    force (that's `dirbrute`'s job) - just a handful of high-value checks.
    """
    parsed = urlparse(base_url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid URL: {base_url!r}")

    origin = f"{parsed.scheme}://{parsed.netloc}"
    findings: list[Finding] = []

    async with httpx.AsyncClient(verify=verify_ssl, timeout=10, follow_redirects=False) as client:
        for path, title, severity, description, remediation, cwe_id, impact, likelihood, references in (
            _SENSITIVE_PATH_CHECKS
        ):
            target_url = origin + path
            try:
                response = await client.get(target_url)
            except httpx.HTTPError:
                continue

            if response.status_code == 200 and response.content:
                findings.append(
                    _build_finding(
                        title=title,
                        description=f"{description} (checked: {target_url})",
                        severity=severity,
                        asset=target_url,
                        category="Information Disclosure",
                        remediation=remediation,
                        cwe_id=cwe_id,
                        impact=impact,
                        likelihood=likelihood,
                        references=list(references),
                        evidence_snippets=[
                            f"GET {target_url} returned status 200 with a {len(response.content)}-byte body."
                        ],
                    )
                )

    return findings


async def check_http_trace_method(url: str, verify_ssl: bool = True) -> list[Finding]:
    """Check whether the HTTP TRACE method is enabled (Cross-Site Tracing)."""
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid URL: {url!r}")

    async with httpx.AsyncClient(verify=verify_ssl, timeout=10, follow_redirects=False) as client:
        try:
            response = await client.request("TRACE", url)
        except httpx.HTTPError:
            return []

    if response.status_code < 400:
        return [
            _build_finding(
                title="HTTP TRACE Method Enabled",
                description=(
                    f"{url} responds to the HTTP TRACE method (status {response.status_code}), "
                    "which can enable Cross-Site Tracing (XST) attacks against cookie-based auth."
                ),
                severity=Severity.MEDIUM,
                asset=url,
                category="Web Security",
                remediation="Disable the TRACE/TRACK HTTP methods on the web server.",
                cwe_id="CWE-693",
                impact="If a client still permits script-driven TRACE requests, an attacker running script on a "
                "related origin could use Cross-Site Tracing to read HttpOnly cookies and other headers that are "
                "normally inaccessible to JavaScript, bypassing the HttpOnly protection.",
                likelihood="Low — essentially all modern browsers block client-side TRACE requests, which limits "
                "real-world exploitability, but the method should still be disabled defensively.",
                references=["https://owasp.org/www-community/attacks/Cross_Site_Tracing"],
                evidence_snippets=[f"TRACE {url} returned status {response.status_code} (expected 4xx/5xx)."],
            )
        ]
    return []


async def scan_web_vulnerabilities(url: str, verify_ssl: bool = True) -> list[Finding]:
    """Scan for common web security issues.

    This is intentionally conservative: it checks for misconfigured headers,
    insecure transport usage, and app-level signs that commonly matter in
    reconnaissance scenarios.
    """
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid URL: {url!r}")

    findings: list[Finding] = []
    findings.extend(await check_security_headers(url, verify_ssl=verify_ssl))

    async with httpx.AsyncClient(verify=verify_ssl, timeout=10, follow_redirects=False) as client:
        try:
            response = await client.get(url)
        except httpx.HTTPError:
            return findings

        if response.status_code >= 500:
            findings.append(
                _build_finding(
                    title="Server Error Exposure",
                    description=f"The target is returning a {response.status_code} server error, which may leak stack traces or operational details.",
                    severity=Severity.MEDIUM,
                    asset=url,
                    category="Web Security",
                    remediation="Review application error handling and hide internal server details from external users.",
                    cwe_id="CWE-209",
                    impact="A 5xx response can leak stack traces, file paths, framework/library versions, or "
                    "database error text, giving an attacker a detailed view of the application's internals.",
                    likelihood="Depends entirely on what the actual error page discloses; manual review of the "
                    "response body is needed to confirm real exposure.",
                    references=["https://owasp.org/www-community/Improper_Error_Handling"],
                    evidence_snippets=[f"GET {url} returned HTTP {response.status_code}."],
                )
            )

        if response.status_code in {401, 403}:
            findings.append(
                _build_finding(
                    title="Authentication Control Visible",
                    description=f"The web service responded with {response.status_code}, indicating a restricted area that should be validated for authorization and account enumeration issues.",
                    severity=Severity.LOW,
                    asset=url,
                    category="Authentication",
                    remediation="Confirm that access controls and error messages do not leak sensitive information.",
                    impact="This is informational: the endpoint does enforce an access control, which is "
                    "expected behavior. The actual risk, if any, depends on whether the authentication "
                    "mechanism, error message wording, or response timing allows account/user enumeration.",
                    likelihood="Not applicable on its own — this finding exists to flag the endpoint for manual "
                    "authorization and enumeration testing, not as a confirmed vulnerability.",
                    evidence_snippets=[f"GET {url} returned HTTP {response.status_code}."],
                )
            )

        findings.extend(_check_cookie_flags(response, url))
        findings.extend(_check_cors_misconfiguration(response, url))
        findings.extend(_check_server_banner(response, url))

    findings.extend(await check_sensitive_paths(url, verify_ssl=verify_ssl))
    findings.extend(await check_http_trace_method(url, verify_ssl=verify_ssl))

    return findings


async def scan_network_vulnerabilities(host: str, ports: list[int]) -> list[Finding]:
    """Scan for network-level security exposure on open ports.

    This is a low-risk reconnaissance function that checks whether common
    services are reachable and then raises findings for known risky services.
    """
    if not host:
        raise ValueError("Host is required")

    findings: list[Finding] = []
    unique_ports = sorted(set(int(port) for port in ports or [] if port is not None))

    for port in unique_ports:
        try:
            with socket.create_connection((host, port), timeout=1.5):
                pass
        except OSError:
            continue

        if port in DANGEROUS_PORTS:
            info = DANGEROUS_PORTS[port]
            findings.append(
                _build_finding(
                    title=f"{info['title'].title()}",
                    description=f"Port {port} is open on {host} and exposes a service that commonly needs strict access control.",
                    severity=info["severity"],
                    asset=f"{host}:{port}",
                    category="Network",
                    remediation="Restrict access to this port using firewall rules, authentication, and service hardening.",
                    cwe_id=info["cwe_id"],
                    impact=info["impact"],
                    likelihood=info["likelihood"],
                    references=list(info["references"]),
                    evidence_snippets=[f"TCP connect to {host}:{port} succeeded."],
                )
            )

    return findings
