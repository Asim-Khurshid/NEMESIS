"""Tests for modules/spider.py (web crawler).

These focus on WebSpider's pure HTML-parsing methods and deterministic
HTTP behavior without contacting a live target.
"""

import httpx
import pytest

from modules.spider import WebSpider


def make_spider(base_url="https://example.test"):
    return WebSpider(base_url=base_url, max_depth=2, max_pages=10)


def test_is_same_domain_true_for_matching_netloc():
    spider = make_spider()
    assert spider.is_same_domain("https://example.test/page") is True


def test_is_same_domain_false_for_external_host():
    spider = make_spider()
    assert spider.is_same_domain("https://evil.test/page") is False


def test_normalize_url_resolves_relative_path():
    spider = make_spider()
    result = spider.normalize_url("/about", "https://example.test/home")
    assert result == "https://example.test/about"


def test_normalize_url_drops_fragment():
    spider = make_spider()
    result = spider.normalize_url("/page#section2", "https://example.test/")
    assert result == "https://example.test/page"


def test_normalize_url_rejects_javascript_and_mailto_links():
    spider = make_spider()
    assert spider.normalize_url("javascript:void(0)", "https://example.test/") is None
    assert spider.normalize_url("mailto:test@example.test", "https://example.test/") is None
    assert spider.normalize_url("#top", "https://example.test/") is None


def test_normalize_url_rejects_cross_domain_link():
    spider = make_spider()
    assert spider.normalize_url("https://evil.test/steal", "https://example.test/") is None


def test_extract_links_finds_href_and_src():
    spider = make_spider()
    html = """
    <a href="/products">Products</a>
    <a href="https://evil.test/ignored">external</a>
    <img src="/logo.png">
    """
    links = spider.extract_links(html, "https://example.test/")
    assert "https://example.test/products" in links
    assert "https://example.test/logo.png" in links
    assert not any("evil.test" in link for link in links)


def test_extract_forms_captures_action_method_and_inputs():
    spider = make_spider()
    html = """
    <form action="/login" method="post">
        <input type="text" name="username">
        <input type="password" name="password">
    </form>
    """
    forms = spider.extract_forms(html, "https://example.test/signin")
    assert len(forms) == 1
    form = forms[0]
    assert form["action"] == "https://example.test/login"
    assert form["method"] == "POST"
    assert set(form["inputs"]) == {"username", "password"}
    # Inputs should also be tracked as discovered parameters on the result.
    assert "username" in spider.result.parameters


def test_extract_forms_ignores_form_with_no_named_inputs():
    spider = make_spider()
    html = '<form action="/search"><button type="submit">Go</button></form>'
    forms = spider.extract_forms(html, "https://example.test/")
    assert forms == []


def test_extract_js_files_only_matches_js_extension():
    spider = make_spider()
    html = """
    <script src="/static/app.js"></script>
    <script src="/static/app.min.js?v=2"></script>
    <link rel="stylesheet" href="/static/app.css">
    """
    js_files = spider.extract_js_files(html, "https://example.test/")
    assert "https://example.test/static/app.js" in js_files
    assert any("app.min.js" in f for f in js_files)
    assert not any(f.endswith(".css") for f in js_files)


def test_extract_api_endpoints_matches_api_and_versioned_paths():
    spider = make_spider()
    html = """fetch("/api/users"); fetch('/v2/orders');"""
    endpoints = spider.extract_api_endpoints(html)
    assert any("/api/users" in e for e in endpoints)
    assert any("/v2/orders" in e for e in endpoints)


def test_extract_emails_finds_and_dedupes():
    spider = make_spider()
    html = "Contact admin@example.test or admin@example.test for support."
    emails = spider.extract_emails(html)
    assert emails == ["admin@example.test"]


def test_extract_url_params_returns_query_keys():
    spider = make_spider()
    params = spider.extract_url_params("https://example.test/search?q=test&page=2")
    assert set(params) == {"q", "page"}


def test_extract_url_params_empty_for_no_query():
    spider = make_spider()
    assert spider.extract_url_params("https://example.test/about") == []


@pytest.mark.asyncio
async def test_crawl_page_does_not_follow_redirects_even_if_client_default_is_enabled():
    requested_urls = []

    def handler(request):
        requested_urls.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://127.0.0.1/admin"})

    spider = make_spider()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True) as client:
        page = await spider.crawl_page("https://example.test/", 0, client)

    assert page is None
    assert requested_urls == ["https://example.test/"]
    assert spider.result.endpoints[0].status_code == 302
