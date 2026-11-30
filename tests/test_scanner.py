"""
NEMESIS-CLI Scanner Tests
======================
Tests for the async scanner.
"""

import asyncio

import pytest

from core.scanner import COMMON_PORTS, SERVICE_SIGNATURES, ReconEngine
from utils.config import NemesisConfig


class TestWhoisNormalization:
    """Regression tests for WHOIS field normalization.

    python-whois returns inconsistent shapes across TLDs: a field such
    as `status` or `name_servers` may be None, a single str, or a
    list/tuple. ``list("some string")`` silently explodes the string
    into a list of individual characters - this previously showed up
    in generated reports as a WHOIS "Status" of "D, o, m, a, i, n, ...".
    """

    def test_str_list_handles_plain_string(self):
        assert ReconEngine._whois_as_str_list("Domain is Registered") == ["Domain is Registered"]

    def test_str_list_handles_list(self):
        assert ReconEngine._whois_as_str_list(["active", "locked"]) == ["active", "locked"]

    def test_str_list_handles_tuple(self):
        assert ReconEngine._whois_as_str_list(("ns1.example.com", "ns2.example.com")) == [
            "ns1.example.com",
            "ns2.example.com",
        ]

    def test_str_list_handles_none_and_empty(self):
        assert ReconEngine._whois_as_str_list(None) == []
        assert ReconEngine._whois_as_str_list([]) == []
        assert ReconEngine._whois_as_str_list("") == []

    def test_str_handles_single_value(self):
        assert ReconEngine._whois_as_str("2026-07-09") == "2026-07-09"

    def test_str_handles_list_of_dates(self):
        # Some TLDs report multiple creation/expiration records.
        assert ReconEngine._whois_as_str(["2026-07-09", "2027-07-09"]) == "2026-07-09"

    def test_str_handles_none(self):
        assert ReconEngine._whois_as_str(None) is None


class TestReconEngine:
    """Tests for ReconEngine."""

    @pytest.fixture
    def config(self):
        """Create test config."""
        return NemesisConfig()

    @pytest.fixture
    def engine(self, config):
        """Create test engine."""
        return ReconEngine(config)

    def test_parse_ports_common_preset(self, engine):
        """The common preset documents its actual bundled port count."""
        ports = engine._parse_ports("common")
        assert ports == COMMON_PORTS
        assert len(ports) > 1000
        assert set(range(1, 1025)) <= set(ports)
        assert len(set(ports)) == len(ports)
        assert 80 in ports
        assert 443 in ports

    def test_parse_ports_legacy_preset(self, engine):
        """Keep the historical preset spelling working for existing scripts."""
        assert engine._parse_ports("top-1000") == COMMON_PORTS

    def test_parse_ports_custom(self, engine):
        """Test custom port list parsing."""
        ports = engine._parse_ports("22,80,443")
        assert ports == [22, 80, 443]

    def test_parse_ports_full_preset(self, engine):
        ports = engine._parse_ports("full")

        assert len(ports) == 65535
        assert ports[0] == 1
        assert ports[-1] == 65535

    def test_parse_ports_top_n(self, engine):
        """Test top-N port parsing."""
        ports = engine._parse_ports("top-10")
        assert ports == COMMON_PORTS[:10]
        with pytest.raises(ValueError, match="exceeds"):
            engine._parse_ports(f"top-{len(COMMON_PORTS) + 1}")
        assert engine._parse_ports("top-297")[:5] == COMMON_PORTS[:5]

    def test_parse_ports_all_alias_and_ranges(self, engine):
        assert len(engine._parse_ports("all")) == 65535
        assert engine._parse_ports("22,80,8000-8003") == [22, 80, 8000, 8001, 8002, 8003]
        assert len(engine._parse_ports("1-65535")) == 65535
        for bad in ("10-5", "0-10", "1-70000", "a-b"):
            with pytest.raises(ValueError):
                engine._parse_ports(bad)

    def test_full_scan_guard_covers_ranges_and_all(self):
        from core.scanner import is_full_port_spec

        assert is_full_port_spec("full") and is_full_port_spec("all") and is_full_port_spec("1-65535")
        assert not is_full_port_spec("common") and not is_full_port_spec("1-1000")

    def test_parse_ports_invalid(self, engine):
        """Test invalid port specs raise ValueError."""
        for bad in ["", "abc", "0", "99999", "80-abc", "top-0", "top-abc", "22,foo"]:
            with pytest.raises(ValueError):
                engine._parse_ports(bad)

    def test_parse_ports_dedup_sorted(self, engine):
        """Custom lists are deduplicated and sorted."""
        assert engine._parse_ports("443,22,22,80") == [22, 80, 443]

    def test_service_signatures(self):
        """Test service signature mapping."""
        assert SERVICE_SIGNATURES[22] == "ssh"
        assert SERVICE_SIGNATURES[80] == "http"
        assert SERVICE_SIGNATURES[443] == "https"


class TestSubdomainWordlist:
    """Tests for subdomain wordlist."""

    @pytest.fixture
    def engine(self):
        return ReconEngine(NemesisConfig())

    def test_default_wordlist(self, engine):
        """Test default wordlist loaded."""
        wordlist = engine._load_subdomain_wordlist()
        assert len(wordlist) > 0
        assert "www" in wordlist
        assert "mail" in wordlist
        assert "api" in wordlist


# Async tests
@pytest.mark.asyncio
class TestAsyncScanning:
    """Async scanning tests."""

    @pytest.fixture
    def engine(self):
        return ReconEngine(NemesisConfig())

    async def test_port_scan_timeout(self, engine):
        """Test port scan handles timeouts."""
        # This should complete without hanging
        from models.target import ReconResult, Target

        result = ReconResult(target=Target.from_string("127.0.0.1"))

        # Scan a port that will timeout
        await engine._scan_ports("127.0.0.1", [65432], result)

        # Should complete without error
        assert result.ports_scanned == 1

    async def test_full_scan_requires_explicit_allowlist(self, engine):
        with pytest.raises(ValueError, match="Full port scans require"):
            await engine.run_recon(
                "example.com",
                ports="full",
                run_subdomains=False,
                run_whois=False,
                run_http=False,
            )

    async def test_port_scan_worker_pool_bounds_active_connections(self, engine, monkeypatch):
        from models.target import PortInfo, ReconResult, Target

        engine.config.scanner.max_concurrent_ports = 2
        engine.config.scanner.port_backend = "connect"
        activity = {"active": 0, "max_active": 0}

        async def fake_sock_connect(self_loop, sock, addr):
            activity["active"] += 1
            activity["max_active"] = max(activity["max_active"], activity["active"])
            await asyncio.sleep(0)
            activity["active"] -= 1

        loop = asyncio.get_running_loop()
        monkeypatch.setattr(type(loop), "sock_connect", fake_sock_connect, raising=False)
        monkeypatch.setattr("utils.portscan.raise_fd_limit", lambda wanted: 100000)
        result = ReconResult(target=Target.from_string("127.0.0.1"))

        await engine._scan_ports("127.0.0.1", list(range(1000, 1010)), result)

        assert result.ports_scanned == 10
        assert len(result.open_ports) == 10
        assert all(isinstance(port, PortInfo) for port in result.open_ports)
        assert activity["max_active"] <= 2

    async def test_recon_records_task_failures(self, engine, monkeypatch):
        async def fail_scan(*args, **kwargs):
            raise RuntimeError("scanner unavailable")

        monkeypatch.setattr(engine, "_scan_ports", fail_scan)
        result = await engine.run_recon(
            "127.0.0.1",
            ports="80",
            run_subdomains=False,
            run_whois=False,
            run_http=False,
        )

        assert result.errors == ["ports task failed: scanner unavailable"]


@pytest.mark.asyncio
async def test_probe_http_trips_circuit_breaker_for_unreachable_host(monkeypatch):
    """A target that fails every connection attempt should stop being
    retried once its probe circuit breaker opens, instead of every single
    port/scheme combination each eating the full http_timeout."""
    import httpx

    from models.target import PortInfo, ReconResult, Target

    config = NemesisConfig()
    config.scanner.http_probe_circuit_failure_threshold = 2
    config.scanner.http_probe_rate_limit = 1000  # don't let throttling slow the test
    engine = ReconEngine(config)

    attempts = {"count": 0}

    class _FailingClient:
        async def get(self, url):
            attempts["count"] += 1
            raise httpx.ConnectError("refused")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: _FailingClient())

    result = ReconResult(
        target=Target(identifier="dead.example.com"),
        open_ports=[PortInfo(port=80), PortInfo(port=443), PortInfo(port=8080)],
    )

    await engine._probe_http("dead.example.com", result)

    assert result.http_services == []
    # 3 ports x up to 2 schemes each = up to 6 possible attempts; the
    # breaker opens after 2 consecutive failures, so later probes should
    # short-circuit rather than all 6 actually reaching the fake client.
    assert attempts["count"] < 6


@pytest.mark.asyncio
async def test_probe_http_checks_nonstandard_open_ports(monkeypatch):
    """A real HTTP service on a non-standard port (not in the hardcoded
    well-known-port list, and not labeled 'http*' by the static
    SERVICE_SIGNATURES/COMMON_PORTS lookup) must still be probed, since
    the port scan already confirmed it's open. Regression test for a bug
    where only a fixed port list [80, 443, 8080, 8443, 8000, 8888, 3000,
    5000] (or ports whose static service name happened to contain
    'http') was ever probed, silently skipping real services on ports
    like 8899/9090/etc."""
    import httpx

    from models.target import PortInfo, ReconResult, Target

    config = NemesisConfig()
    config.scanner.http_probe_rate_limit = 1000
    engine = ReconEngine(config)

    requested_urls = []

    class _FakeResponse:
        status_code = 200
        headers = {"content-type": "text/html"}
        text = "<html><title>Test</title></html>"
        url = "http://127.0.0.1:8899"

    class _FakeClient:
        async def get(self, url):
            requested_urls.append(url)
            if "8899" in url and url.startswith("http://"):
                return _FakeResponse()
            raise httpx.ConnectError("refused")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: _FakeClient())

    # Port 8899 is not in the hardcoded HTTP-port list and has no
    # recognizable service name - exactly the case that was previously
    # skipped entirely.
    result = ReconResult(
        target=Target(identifier="127.0.0.1"),
        open_ports=[PortInfo(port=8899, state="open", service=None)],
    )

    await engine._probe_http("127.0.0.1", result)

    assert any("8899" in url for url in requested_urls)
    assert len(result.http_services) == 1
    assert result.http_services[0].status_code == 200


class TestServiceSignatureCoverage:
    """Regression tests for cPanel/WHM port labelling.

    Ports 2082/2083/2086/2087/2095/2096 are extremely common on shared
    hosting (exactly what a real-world scan of a university site turns up),
    but were missing from SERVICE_SIGNATURES. That meant `_service_name`
    fell through to `socket.getservbyport`, which left most of them
    unlabeled and mislabeled 2086 as "gnunet" (an unrelated /etc/services
    entry) in generated reports.
    """

    def test_cpanel_whm_webmail_ports_labeled(self):
        assert SERVICE_SIGNATURES[2082] == "cpanel"
        assert SERVICE_SIGNATURES[2083] == "cpanel-ssl"
        assert SERVICE_SIGNATURES[2086] == "whm"
        assert SERVICE_SIGNATURES[2087] == "whm-ssl"
        assert SERVICE_SIGNATURES[2095] == "webmail"
        assert SERVICE_SIGNATURES[2096] == "webmail-ssl"


@pytest.mark.asyncio
class TestCnameResolution:
    """Regression tests for DomainInfo.cname.

    The subdomain resolver only ever performed an A-record lookup
    (socket.getaddrinfo); nothing ever set DomainInfo.cname even though the
    field exists and the HTML/Markdown report templates render a "CNAME"
    column for it - so that column was unconditionally empty.
    """

    @pytest.fixture
    def engine(self):
        return ReconEngine(NemesisConfig())

    async def test_resolve_cname_returns_canonical_name_when_aliased(self, engine, monkeypatch):
        def fake_gethostbyname_ex(name):
            return ("target.example.net", [name], ["10.0.0.1"])

        monkeypatch.setattr("socket.gethostbyname_ex", fake_gethostbyname_ex)
        cname = await engine._resolve_cname("www.example.com", timeout=1.0)
        assert cname == "target.example.net"

    async def test_resolve_cname_returns_none_when_not_aliased(self, engine, monkeypatch):
        def fake_gethostbyname_ex(name):
            return (name, [], ["10.0.0.1"])

        monkeypatch.setattr("socket.gethostbyname_ex", fake_gethostbyname_ex)
        cname = await engine._resolve_cname("example.com", timeout=1.0)
        assert cname is None

    async def test_resolve_cname_returns_none_on_failure(self, engine, monkeypatch):
        def fake_gethostbyname_ex(name):
            raise OSError("no such host")

        monkeypatch.setattr("socket.gethostbyname_ex", fake_gethostbyname_ex)
        cname = await engine._resolve_cname("missing.example.com", timeout=1.0)
        assert cname is None


@pytest.mark.asyncio
class TestBannerGrab:
    """Regression tests for PortInfo.banner/version on a normal connect scan.

    Previously only the unrelated HTTP-fallback recovery path ever set
    `banner`, so every ordinarily-discovered open port showed "-" for both
    Banner and Version in reports, even for protocols like SSH that
    announce a version banner immediately on connect.
    """

    @pytest.fixture
    def engine(self):
        return ReconEngine(NemesisConfig())

    async def test_grab_banners_parses_ssh_version(self, engine, monkeypatch):
        from models.target import PortInfo

        class _FakeReader:
            async def read(self, n):
                return b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"

        class _FakeWriter:
            def close(self):
                pass

            async def wait_closed(self):
                return None

        async def fake_open_connection(host, port):
            return _FakeReader(), _FakeWriter()

        monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

        port_info = PortInfo(port=22, state="open", service="ssh")
        await engine._grab_banners("127.0.0.1", [port_info])

        assert port_info.banner == "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"
        assert port_info.version == "SSH-2.0-OpenSSH_8.9p1"

    async def test_grab_banners_skips_http_like_services(self, engine, monkeypatch):
        from models.target import PortInfo

        called = False

        async def fake_open_connection(host, port):
            nonlocal called
            called = True
            raise AssertionError("should not be called for http-like services")

        monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

        port_info = PortInfo(port=443, state="open", service="https")
        await engine._grab_banners("127.0.0.1", [port_info])

        assert called is False
        assert port_info.banner is None

    async def test_grab_banners_handles_connection_refused(self, engine, monkeypatch):
        from models.target import PortInfo

        async def fake_open_connection(host, port):
            raise ConnectionRefusedError

        monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

        port_info = PortInfo(port=9999, state="open", service=None)
        await engine._grab_banners("127.0.0.1", [port_info])

        assert port_info.banner is None
        assert port_info.version is None


class TestHttpProbeEnrichment:
    """Regression tests for the HTTP/TLS probe gaps that left every
    generated report showing "—"/"Not recorded" in the Technologies,
    Redirect, and TLS Details columns, and empty Version/Banner for
    HTTP(S)-family open ports (cpanel/whm/webmail/http/https)."""

    @pytest.fixture
    def engine(self):
        config = NemesisConfig()
        config.scanner.http_probe_rate_limit = 1000
        return ReconEngine(config)

    async def test_probe_http_fills_technologies_from_response(self, engine, monkeypatch):
        """Technologies was always []: nothing ran signature matching
        against the response the probe already fetched."""
        import httpx as httpx_module

        class _FakeResponse:
            status_code = 200
            headers = {"content-type": "text/html", "server": "nginx/1.18.0", "x-powered-by": "PHP/8.1"}
            text = "<html><body>hi, PHPSESSID cookie user</body></html>"
            url = "http://example.test"
            cookies = type("C", (), {"items": lambda self: [("PHPSESSID", "abc")]})()

        class _FakeClient:
            async def get(self, url):
                return _FakeResponse()

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        monkeypatch.setattr(httpx_module, "AsyncClient", lambda **kwargs: _FakeClient())

        from models.target import PortInfo, ReconResult, Target

        result = ReconResult(target=Target(identifier="example.test"), open_ports=[PortInfo(port=80, service="http")])
        await engine._probe_http("example.test", result)

        assert len(result.http_services) == 1
        service = result.http_services[0]
        names = {t.split(" ")[0] for t in service.technologies}
        assert "nginx" in names
        assert "PHP" in names

    async def test_probe_http_fills_redirect_url_from_location_header(self, engine, monkeypatch):
        """redirect_url was always None: with follow_redirects off, httpx
        never rewrites response.url, so it could never differ from the
        request url. The real redirect target is the Location header."""
        import httpx as httpx_module

        class _FakeResponse:
            status_code = 301
            headers = {"content-type": "text/html", "location": "https://example.test/moved"}
            text = ""
            url = "http://example.test"

        class _FakeClient:
            async def get(self, url):
                return _FakeResponse()

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        monkeypatch.setattr(httpx_module, "AsyncClient", lambda **kwargs: _FakeClient())

        from models.target import PortInfo, ReconResult, Target

        result = ReconResult(target=Target(identifier="example.test"), open_ports=[PortInfo(port=80, service="http")])
        await engine._probe_http("example.test", result)

        assert result.http_services[0].redirect_url == "https://example.test/moved"

    async def test_probe_http_fills_tls_info_for_https(self, engine, monkeypatch):
        """tls_info was always None: nothing captured the TLS handshake
        itself (httpx's response exposes no cert/cipher details)."""
        import httpx as httpx_module

        class _FakeResponse:
            status_code = 200
            headers = {"content-type": "text/html"}
            text = ""
            url = "https://example.test"

        class _FakeClient:
            async def get(self, url):
                return _FakeResponse()

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        monkeypatch.setattr(httpx_module, "AsyncClient", lambda **kwargs: _FakeClient())

        async def fake_get_tls_details(self, host, port, *, timeout):
            return {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "subject": "CN=example.test"}

        monkeypatch.setattr(ReconEngine, "_get_tls_details", fake_get_tls_details)

        from models.target import PortInfo, ReconResult, Target

        result = ReconResult(target=Target(identifier="example.test"), open_ports=[PortInfo(port=443, service="https")])
        await engine._probe_http("example.test", result)

        tls_info = result.http_services[0].tls_info
        assert tls_info is not None
        assert tls_info["protocol"] == "TLSv1.3"
        assert tls_info["subject"] == "CN=example.test"

    def test_backfill_port_banners_fills_skipped_http_family_ports(self, engine):
        """_grab_banners deliberately skips cpanel/whm/webmail/http(s) ports
        (a plaintext read against them just times out) - without a
        backfill from the HTTP/TLS probe data, those ports always showed
        an empty Version/Banner in the report, even when the probe just
        above had already learned the Server header for that same port."""
        from models.target import HttpService, PortInfo, ReconResult, Target

        result = ReconResult(
            target=Target(identifier="example.test"),
            open_ports=[PortInfo(port=2082, service="cpanel", state="open")],
            http_services=[
                HttpService(
                    url="http://example.test:2082",
                    status_code=301,
                    server="cloudflare",
                    tls_info=None,
                )
            ],
        )

        engine._backfill_port_banners(result)

        port_info = result.open_ports[0]
        assert port_info.banner is not None
        assert "cloudflare" in port_info.banner
        assert port_info.version == "cloudflare"

    def test_backfill_port_banners_leaves_manually_set_fields_alone(self, engine):
        """A banner/version already populated by _grab_banners (a real
        plaintext greeting) must not be clobbered by the HTTP backfill."""
        from models.target import HttpService, PortInfo, ReconResult, Target

        result = ReconResult(
            target=Target(identifier="example.test"),
            open_ports=[PortInfo(port=80, service="http", banner="existing-banner", version="existing-version")],
            http_services=[HttpService(url="http://example.test", status_code=200, server="nginx")],
        )

        engine._backfill_port_banners(result)

        assert result.open_ports[0].banner == "existing-banner"
        assert result.open_ports[0].version == "existing-version"


class TestWhoisFallbackAndRaw:
    """Regression tests for riphah.edu.pk-style reports where Registrar/
    Organization/Updated/Country/DNSSEC/Registrant emails all showed "Not
    Available": the `whois` library only ships TLD-specific parsers for a
    couple dozen gTLDs, so a TLD like .pk falls back to generic ICANN-style
    regexes that many registries' plain-text WHOIS output doesn't use."""

    @pytest.fixture
    def engine(self):
        return ReconEngine(NemesisConfig())

    class _FakeWhoisEntry(dict):
        """Mimics whois.parser.WhoisEntry: a dict with attribute-style
        access via __getattr__, plus a `.text` holding the raw response."""

        def __init__(self, data, text):
            super().__init__(data)
            self.text = text

        def __getattr__(self, name):
            return self.get(name)

    async def test_whois_lookup_recovers_fields_via_fallback_patterns(self, engine, monkeypatch):
        raw_text = (
            "Domain Name: riphah.edu.pk\n"
            "Domain Status: Domain is Registered\n"
            "Sponsoring Registrar: PKNIC-REG1\n"
            "Registrant Organization: Riphah International University\n"
            "Creation Date: 1998-07-09\n"
            "Expiration Date: 2028-07-09\n"
            "Last Updated On: 2026-06-01\n"
            "Registrant-Country: PK\n"
            "DNSSEC: unsigned\n"
            "Name Server: cesar.ns.cloudflare.com\n"
        )
        entry = self._FakeWhoisEntry(
            {
                "registrar": None,
                "org": None,
                "creation_date": "1998-07-09",
                "expiration_date": "2028-07-09",
                "updated_date": None,
                "name_servers": "cesar.ns.cloudflare.com",
                "status": "Domain is Registered",
                "emails": None,
                "country": None,
                "dnssec": None,
            },
            raw_text,
        )

        import whois as whois_module

        monkeypatch.setattr(whois_module, "whois", lambda target: entry)

        from models.target import ReconResult, Target

        result = ReconResult(target=Target(identifier="riphah.edu.pk"))
        await engine._whois_lookup("riphah.edu.pk", result)

        assert result.whois is not None
        assert result.whois.registrar == "PKNIC-REG1"
        assert result.whois.org == "Riphah International University"
        assert result.whois.updated_date == "2026-06-01"
        assert result.whois.country == "PK"
        assert result.whois.dnssec == "unsigned"
        # The raw response itself must always be kept, so a field no
        # pattern (primary or fallback) recovers is still visible to a
        # human reading the report instead of just vanishing as "—".
        assert result.whois.raw == raw_text

    async def test_whois_lookup_leaves_fields_none_when_truly_absent(self, engine, monkeypatch):
        """A field that's genuinely not in the registry's response (e.g. a
        registry that redacts registrant emails) must stay None rather than
        the fallback patterns inventing a match."""
        raw_text = "Domain Name: example.test\nCreation Date: 2020-01-01\n"
        entry = self._FakeWhoisEntry(
            {"registrar": None, "org": None, "creation_date": "2020-01-01"},
            raw_text,
        )

        import whois as whois_module

        monkeypatch.setattr(whois_module, "whois", lambda target: entry)

        from models.target import ReconResult, Target

        result = ReconResult(target=Target(identifier="example.test"))
        await engine._whois_lookup("example.test", result)

        assert result.whois.registrar is None
        assert result.whois.org is None
        assert result.whois.country is None
        assert result.whois.raw == raw_text

    async def test_whois_lookup_prefers_library_field_over_fallback(self, engine, monkeypatch):
        """When the library's own TLD-specific parser already extracted a
        field, the generic fallback patterns must not override it."""
        raw_text = "Registrar: Real Registrar Inc\nSponsoring Registrar: Wrong One\n"
        entry = self._FakeWhoisEntry({"registrar": "Real Registrar Inc"}, raw_text)

        import whois as whois_module

        monkeypatch.setattr(whois_module, "whois", lambda target: entry)

        from models.target import ReconResult, Target

        result = ReconResult(target=Target(identifier="example.test"))
        await engine._whois_lookup("example.test", result)

        assert result.whois.registrar == "Real Registrar Inc"
