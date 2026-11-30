"""Tests for the fast port scanner backends."""

import socket

import pytest

from utils import portscan


def test_compress_ports():
    assert portscan.compress_ports([1, 2, 3, 5, 8, 9, 3]) == "1-3,5,8-9"
    assert portscan.compress_ports([]) == ""
    assert portscan.compress_ports(range(1, 65536)) == "1-65535"


@pytest.mark.asyncio
async def test_connect_scan_finds_open_ports_and_dns_failure():
    servers = []
    for _ in range(3):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(10)
        servers.append(s)
    open_ports = sorted(s.getsockname()[1] for s in servers)
    try:
        probe = sorted(set(open_ports) | {p for p in range(open_ports[0] - 3, open_ports[0] + 3) if p > 0})
        progress = []
        out = await portscan.connect_scan("127.0.0.1", probe, concurrency=50, timeout=1.0, on_progress=progress.append)
        assert out.backend == "connect"
        assert out.open_ports == sorted(set(open_ports) & set(probe))
        assert sum(progress) == len(probe)
    finally:
        for s in servers:
            s.close()

    out = await portscan.connect_scan("no-such-host.invalid", [80, 443])
    assert out.failures[portscan.FAIL_DNS] == 2 and not out.open_ports


@pytest.mark.asyncio
async def test_naabu_backend_used_for_large_scans_and_fallback(monkeypatch):
    monkeypatch.setattr(portscan, "naabu_installed", lambda: True)
    naabu_calls = []
    connect_calls = []

    async def fake_naabu_scan(host, ports, *, rate, timeout):
        naabu_calls.append((host, ports, rate, timeout))
        if host == "example.test" and len(ports) == 2000:
            return portscan.PortScanOutcome(open_ports=[22, 1999], backend="naabu")
        return None

    async def fake_connect_scan(host, ports, *, concurrency=2000, timeout=1.0, on_progress=None):
        connect_calls.append((host, ports))
        return portscan.PortScanOutcome(backend="connect")

    monkeypatch.setattr(portscan, "naabu_scan", fake_naabu_scan)
    monkeypatch.setattr(portscan, "connect_scan", fake_connect_scan)
    big = list(range(1, 2001))
    out = await portscan.scan_ports("example.test", big, backend="auto")
    assert out.backend == "naabu" and out.open_ports == [22, 1999]
    assert naabu_calls == [("example.test", big, 7000, 1.0)]

    # small scans stay on the built-in scanner (no process start-up cost)
    out = await portscan.scan_ports("example.test", [1], backend="auto", timeout=0.2)
    assert out.backend == "connect"
    assert connect_calls == [("example.test", [1])]

    # naabu failing falls back to the built-in scanner
    out = await portscan.scan_ports("example.test", [1, 2], backend="naabu", timeout=0.2)
    assert out.backend == "connect"
    assert connect_calls[-1] == ("example.test", [1, 2])

@pytest.mark.asyncio
@pytest.mark.parametrize('ports,concurrency,timeout', [([0], 1, 1), ([65536], 1, 1), ([True], 1, 1), ([80], 0, 1), ([80], 1, 0)])
async def test_connect_scan_rejects_invalid_inputs(ports, concurrency, timeout):
    with pytest.raises(ValueError):
        await portscan.connect_scan('127.0.0.1', ports, concurrency=concurrency, timeout=timeout)


@pytest.mark.asyncio
async def test_connect_scan_cancellation_propagates(monkeypatch):
    import asyncio
    async def slow_resolve(host):
        await asyncio.sleep(30)
    monkeypatch.setattr(portscan, '_resolve', slow_resolve)
    task = asyncio.create_task(portscan.connect_scan('example.test', [80]))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
