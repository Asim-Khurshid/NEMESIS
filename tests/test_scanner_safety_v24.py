"""Offline regression tests for HTTP scan scope and bounded concurrency."""
import asyncio

import httpx
import pytest

from core.scanner import ReconEngine
from models.target import PortInfo, ReconResult, Target
from utils.config import NemesisConfig
from utils.http_scope import get_scoped_redirects, is_allowed_redirect


@pytest.mark.asyncio
async def test_redirects_only_follow_same_host_in_scope():
    urls = []

    def handler(request):
        urls.append(str(request.url))
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/landing"})
        return httpx.Response(200, text="ok")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        response = await get_scoped_redirects(client, "https://example.test/", NemesisConfig())
    assert response.status_code == 200
    assert urls == ["https://example.test/", "https://example.test/landing"]


@pytest.mark.asyncio
@pytest.mark.parametrize("redirect", [
    "https://outside.test/", "http://127.0.0.1/admin", "http://example.test/insecure",
    "file:///etc/passwd", "//example.test@outside.test/admin",
])
async def test_external_private_and_downgrade_redirects_never_requested(redirect):
    requests = []

    def handler(request):
        requests.append(str(request.url))
        return httpx.Response(302, headers={"location": redirect})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        response = await get_scoped_redirects(client, "https://example.test/", NemesisConfig())
    assert response.status_code == 302
    assert requests == ["https://example.test/"]


def test_url_allowlist_path_is_respected_on_redirect():
    config = NemesisConfig()
    config.security.allowed_targets = ["https://example.test/app"]
    assert is_allowed_redirect("https://example.test/app", "https://example.test/app/settings", config)
    assert not is_allowed_redirect("https://example.test/app", "https://example.test/admin", config)
    assert not is_allowed_redirect("https://example.test/app", "http://example.test/app", config)


@pytest.mark.asyncio
async def test_redirect_loop_does_not_hang():
    visited = []

    def handler(request):
        visited.append(str(request.url))
        return httpx.Response(302, headers={"location": "/"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        response = await asyncio.wait_for(get_scoped_redirects(client, "https://example.test/", NemesisConfig()), 0.5)
    assert response.status_code == 302
    assert len(visited) == 1


@pytest.mark.asyncio
async def test_http_probe_obeys_max_concurrent_http(monkeypatch):
    config = NemesisConfig()
    config.scanner.max_concurrent_http = 2
    config.scanner.http_probe_rate_limit = 1000
    engine = ReconEngine(config)
    activity = {"active": 0, "max": 0, "requests": 0}

    class FakeClient:
        async def get(self, url):
            activity["active"] += 1
            activity["requests"] += 1
            activity["max"] = max(activity["max"], activity["active"])
            await asyncio.sleep(0.001)
            activity["active"] -= 1
            return httpx.Response(200, request=httpx.Request("GET", url), text="hello")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

    async def fake_tls(*args, **kwargs):
        return None

    monkeypatch.setattr(httpx, "AsyncClient", lambda **_: FakeClient())
    monkeypatch.setattr(engine, "_get_tls_details", fake_tls)
    ports = [PortInfo(port=i) for i in range(8000, 8010)]
    result = ReconResult(target=Target.from_string("example.test"), open_ports=ports)
    await engine._probe_http("example.test", result)
    assert activity["requests"] == 2 * len(ports)
    assert activity["max"] <= config.scanner.max_concurrent_http
    assert len(result.http_services) == 2 * len(ports)


@pytest.mark.asyncio
async def test_url_recon_uses_hostname_for_ports_whois_and_http(monkeypatch):
    engine = ReconEngine(NemesisConfig())
    calls = []

    async def fake_ports(host, ports, result):
        calls.append(("ports", host))
        result.open_ports = [PortInfo(port=80)]

    async def fake_whois(host, result):
        calls.append(("whois", host))

    async def fake_http(host, result):
        calls.append(("http", host))

    monkeypatch.setattr(engine, "_scan_ports", fake_ports)
    monkeypatch.setattr(engine, "_whois_lookup", fake_whois)
    monkeypatch.setattr(engine, "_probe_http", fake_http)
    await engine.run_recon("https://example.test/path", ports="80", run_subdomains=False)
    assert calls == [("ports", "example.test"), ("whois", "example.test"), ("http", "example.test")]


@pytest.mark.asyncio
async def test_fallback_does_not_auto_follow_redirects(monkeypatch):
    client_configs = []

    class FakeClient:
        async def get(self, url):
            return httpx.Response(302, request=httpx.Request("GET", url), headers={"location": "http://127.0.0.1"})

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

    def factory(**kwargs):
        client_configs.append(kwargs)
        return FakeClient()

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    config = NemesisConfig()
    config.scanner.follow_redirects = True
    result = await ReconEngine(config)._http_fallback_probe("example.test")
    assert result is not None and result.port == 443
    assert client_configs and client_configs[0]["follow_redirects"] is False


@pytest.mark.asyncio
async def test_malformed_content_length_does_not_hide_http_service(monkeypatch):
    config = NemesisConfig()
    engine = ReconEngine(config)

    class FakeClient:
        async def get(self, url):
            return httpx.Response(
                200,
                request=httpx.Request("GET", url),
                headers={"content-length": "definitely-not-an-integer"},
                text="hello",
            )

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

    monkeypatch.setattr(httpx, "AsyncClient", lambda **_: FakeClient())
    result = ReconResult(target=Target.from_string("example.test"), open_ports=[PortInfo(port=80)])
    await engine._probe_http("example.test", result)
    assert len(result.http_services) == 1
    assert result.http_services[0].content_length is None


def test_tls_protocol_is_obtained_before_socket_closes(monkeypatch):
    from core import scanner as scanner_module

    class FakeSocket:
        def __init__(self):
            self.closed = False
        def __enter__(self):
            return self
        def __exit__(self, *_):
            self.closed = True
        def getpeercert(self, binary_form=False):
            return b"cert" if binary_form else {}
        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        def version(self):
            if self.closed:
                raise RuntimeError("socket already closed")
            return "TLSv1.3"

    fake_tls = FakeSocket()

    class FakeContext:
        def wrap_socket(self, sock, server_hostname):
            return fake_tls

    monkeypatch.setattr(scanner_module.ssl, "create_default_context", lambda: FakeContext())
    monkeypatch.setattr(scanner_module.socket, "create_connection", lambda *args, **kwargs: FakeSocket())
    result = ReconEngine(NemesisConfig())._handshake_tls("example.test", 443, timeout=1, verify=True)
    assert fake_tls.closed
    assert result["protocol"] == "TLSv1.3"
    assert result["sha256_fingerprint"]


@pytest.mark.asyncio
async def test_scanner_itself_never_requests_out_of_scope_redirect(monkeypatch):
    config = NemesisConfig()
    config.scanner.follow_redirects = True
    engine = ReconEngine(config)
    real_async_client = httpx.AsyncClient
    requests = []

    def handler(request):
        requests.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://127.0.0.1/internal"})

    def factory(**kwargs):
        return real_async_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    result = ReconResult(target=Target.from_string("example.test"), open_ports=[PortInfo(port=80)])
    await engine._probe_http("example.test", result)
    assert requests == ["http://example.test"]
    assert len(result.http_services) == 1
    assert result.http_services[0].status_code == 302
    assert result.http_services[0].redirect_url == "http://127.0.0.1/internal"


@pytest.mark.asyncio
async def test_path_scoped_url_does_not_authorize_host_wide_port_probe():
    config = NemesisConfig()
    config.security.allowed_targets = ["https://example.test/app"]
    engine = ReconEngine(config)
    with pytest.raises(ValueError, match="host-level authorization"):
        await engine.run_recon("https://example.test/app", ports="80", run_subdomains=False, run_whois=False)


@pytest.mark.asyncio
async def test_direct_engine_uses_configured_target_allowlist():
    config = NemesisConfig()
    config.security.allowed_targets = ["allowed.test"]
    engine = ReconEngine(config)
    with pytest.raises(ValueError, match="not authorized"):
        await engine.run_recon("other.test", ports="80", run_subdomains=False, run_whois=False)
