"""Regression tests for external certificate data and target parsing."""
import asyncio
from unittest.mock import AsyncMock
import pytest
from modules import recon

def test_ct_malformed_entries_are_ignored(monkeypatch):
    class Response:
        status_code = 200
        text = "records"
        def json(self):
            return [None, 4, {"name_value": "app.example.com", "issuer_name": None}]
    class Client:
        def __init__(self, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): pass
        async def get(self, *args, **kwargs): return Response()
    monkeypatch.setattr(recon.httpx, "AsyncClient", Client)
    assert asyncio.run(recon._crtsh_certificates("example.com")) == [{"name":"app.example.com", "issuer":"", "not_before":None, "not_after":None}]

def test_passive_recon_ipv6_and_hostname(monkeypatch):
    seen = []
    async def resolve(domain):
        seen.append(domain)
        return {"A":[], "AAAA":[]}
    async def certs(domain):
        return []
    monkeypatch.setattr(recon, "_resolve", resolve)
    monkeypatch.setattr(recon, "_crtsh_certificates", certs)
    asyncio.run(recon.passive_recon("https://EXAMPLE.COM:8443/path"))
    asyncio.run(recon.passive_recon("example.com"))
    assert seen == ["example.com", "example.com"]

@pytest.mark.parametrize("target", ["", "http://", "bad host", "https://bad host/"])
def test_invalid_targets_rejected(target):
    with pytest.raises(ValueError):
        asyncio.run(recon.passive_recon(target))
