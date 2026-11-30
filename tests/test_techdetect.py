"""Tests for modules/techdetect.py (technology fingerprinting).

detect_technologies() builds its own httpx.AsyncClient internally with no
injection point, so these tests monkeypatch httpx.AsyncClient.__init__ to
force an httpx.MockTransport in - this keeps the tests hermetic (no real
network calls) while exercising the real signature-matching logic.
"""

import httpx
import pytest

from modules.techdetect import Technology, detect_technologies


def _patch_transport(monkeypatch, handler):
    """Force every httpx.AsyncClient created during the test to use `handler`
    instead of making a real network request."""
    transport = httpx.MockTransport(handler)
    original_init = httpx.AsyncClient.__init__

    def patched_init(self, *args, **kwargs):
        kwargs["transport"] = transport
        original_init(self, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", patched_init)


def test_technology_dataclass_defaults():
    tech = Technology(name="nginx", category="Web Server")
    assert tech.name == "nginx"
    assert tech.version is None
    assert tech.confidence == 100


@pytest.mark.asyncio
async def test_detect_technologies_matches_nginx_server_header(monkeypatch):
    requested_urls = []

    def handler(request):
        requested_urls.append(str(request.url))
        return httpx.Response(200, headers={"server": "nginx/1.18.0"}, text="<html></html>")

    _patch_transport(monkeypatch, handler)

    detected = await detect_technologies("example.test")
    names = [t.name for t in detected]
    assert "nginx" in names
    nginx = next(t for t in detected if t.name == "nginx")
    assert nginx.category == "Web Server"
    assert nginx.version == "1.18.0"
    assert requested_urls == ["https://example.test"]


@pytest.mark.asyncio
async def test_detect_technologies_rejects_non_http_urls():
    with pytest.raises(ValueError, match="HTTP\\(S\\) URL"):
        await detect_technologies("ftp://example.test")


@pytest.mark.asyncio
async def test_detect_technologies_matches_wordpress_body_signature(monkeypatch):
    def handler(request):
        body = '<html><head><link href="/wp-content/themes/mytheme/style.css"></head></html>'
        return httpx.Response(200, headers={}, text=body)

    _patch_transport(monkeypatch, handler)

    detected = await detect_technologies("https://example.test")
    names = [t.name for t in detected]
    assert "WordPress" in names


@pytest.mark.asyncio
async def test_detect_technologies_returns_empty_list_for_blank_page(monkeypatch):
    def handler(request):
        return httpx.Response(200, headers={}, text="<html></html>")

    _patch_transport(monkeypatch, handler)

    detected = await detect_technologies("https://example.test")
    assert detected == []


@pytest.mark.asyncio
async def test_detect_technologies_handles_connection_error_gracefully(monkeypatch):
    def handler(request):
        raise httpx.ConnectError("connection refused", request=request)

    _patch_transport(monkeypatch, handler)

    # Should not raise - the narrowed httpx.HTTPError handler in
    # detect_technologies() should catch this and return an empty list.
    detected = await detect_technologies("https://unreachable.test")
    assert detected == []
