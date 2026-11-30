"""Tests for modules/netmap.py (network discovery/mapping)."""

import socket

import pytest

from modules.netmap import (
    Host,
    NetworkMap,
    get_default_gateway,
    get_vendor_from_mac,
    scan_port,
)


def test_get_vendor_from_mac_known_prefix():
    # "00:1a:2b" is one of the real OUI prefixes in modules.netmap.MAC_VENDORS.
    assert get_vendor_from_mac("00:1A:2B:22:33:44") == "Cisco"


def test_get_vendor_from_mac_unknown_prefix_returns_unknown():
    assert get_vendor_from_mac("ff:ff:ff:00:00:00") == "Unknown"


def test_get_vendor_from_mac_empty_string_returns_empty():
    assert get_vendor_from_mac("") == ""


def test_host_dataclass_defaults():
    host = Host(ip="192.168.1.10")
    assert host.ip == "192.168.1.10"
    assert host.hostname == ""
    assert host.open_ports == []
    assert host.is_gateway is False


def test_network_map_dataclass_defaults():
    net_map = NetworkMap(network="192.168.1.0/24")
    assert net_map.network == "192.168.1.0/24"
    assert net_map.hosts == []
    assert net_map.gateway == ""


@pytest.mark.asyncio
async def test_scan_port_returns_false_for_closed_local_port():
    # Bind a socket to get a genuinely free local port, then immediately
    # close it so scan_port() sees "connection refused" rather than depending
    # on any specific port being closed system-wide.
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    free_port = probe.getsockname()[1]
    probe.close()

    is_open = await scan_port("127.0.0.1", free_port, timeout=1)
    assert is_open is False


@pytest.mark.asyncio
async def test_scan_port_returns_false_on_unreachable_host_without_raising():
    # TEST-NET-1 (RFC 5737) - reserved, non-routable, should time out/refuse
    # rather than ever succeed, and must never raise.
    is_open = await scan_port("192.0.2.1", 9, timeout=0.3)
    assert is_open is False


def test_get_default_gateway_never_raises():
    # Environment-dependent (may or may not find a real gateway in CI/sandboxes),
    # but it must degrade to None instead of raising - this is what the
    # narrowed exception handling in get_default_gateway() guarantees.
    result = get_default_gateway()
    assert result is None or isinstance(result, str)
