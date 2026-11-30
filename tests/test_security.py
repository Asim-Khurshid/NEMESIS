"""Tests for security validation helpers."""

from types import SimpleNamespace

import pytest

from utils.security import (
    enforce_full_port_scan_authorization,
    enforce_target_authorization,
    is_private_or_reserved_host,
    is_private_or_reserved_network,
    validate_target,
)


def test_validate_target_accepts_domain_ip_and_url():
    assert validate_target("example.com") == "example.com"
    assert validate_target("127.0.0.1") == "127.0.0.1"
    assert validate_target("https://example.com/path") == "https://example.com/path"


def test_validate_target_rejects_invalid_values():
    with pytest.raises(ValueError):
        validate_target("not a valid target!")


def test_validate_target_respects_allowlist():
    assert validate_target("example.com", allowed_targets=["example.com"]) == "example.com"
    with pytest.raises(ValueError):
        validate_target("other.example.com", allowed_targets=["example.com"])


def test_validate_target_allowlist_matches_bare_host_against_url_target():
    """A bare-domain allow-list entry ("example.com") used to only match an
    identical literal string, so a URL-form target for that same host
    ("https://example.com/path") was incorrectly rejected. The allow-list is
    meant to authorize a host, not a specific scheme/path/port spelling."""
    assert validate_target("https://example.com/path", allowed_targets=["example.com"]) == "https://example.com/path"
    assert validate_target("https://example.com:8443/", allowed_targets=["example.com"]) == "https://example.com:8443/"
    # A different host must still be rejected.
    with pytest.raises(ValueError):
        validate_target("https://evil.com/path", allowed_targets=["example.com"])


@pytest.mark.parametrize(
    "target",
    [
        "https://example.com.attacker.test/path",
        "https://example.com/application",
    ],
)
def test_validate_target_url_allowlist_does_not_match_outside_scope(target):
    with pytest.raises(ValueError):
        validate_target(target, allowed_targets=["https://example.com/app"])


def test_validate_target_url_allowlist_matches_path_subtree():
    assert (
        validate_target(
            "https://example.com/app/details",
            allowed_targets=["https://example.com/app"],
        )
        == "https://example.com/app/details"
    )


def test_validate_target_allows_private_by_default():
    """allow_private defaults to True so direct callers keep prior behavior."""
    assert validate_target("127.0.0.1") == "127.0.0.1"
    assert validate_target("192.168.1.1") == "192.168.1.1"
    assert validate_target("http://localhost:8080") == "http://localhost:8080"


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.1.1",
        "http://localhost",
        "https://internal.local/app",
        "http://box.internal",
    ],
)
def test_validate_target_rejects_private_when_disallowed(target):
    with pytest.raises(ValueError, match="private/loopback/reserved"):
        validate_target(target, allow_private=False)


def test_validate_target_rejects_private_cidr_when_disallowed():
    with pytest.raises(ValueError, match="private/reserved network"):
        validate_target("192.168.1.0/24", allow_private=False)


def test_validate_target_accepts_public_target_when_private_disallowed():
    assert validate_target("example.com", allow_private=False) == "example.com"
    assert validate_target("8.8.8.8", allow_private=False) == "8.8.8.8"


def test_is_private_or_reserved_host():
    assert is_private_or_reserved_host("127.0.0.1") is True
    assert is_private_or_reserved_host("10.1.2.3") is True
    assert is_private_or_reserved_host("localhost") is True
    assert is_private_or_reserved_host("myapp.internal") is True
    assert is_private_or_reserved_host("example.com") is False
    assert is_private_or_reserved_host("8.8.8.8") is False


def test_is_private_or_reserved_network():
    assert is_private_or_reserved_network("192.168.1.0/24") is True
    assert is_private_or_reserved_network("10.0.0.0/8") is True
    assert is_private_or_reserved_network("8.8.8.0/24") is False


def _config(*, require_authorization=True, allowed_targets=None, allow_private_targets=False):
    return SimpleNamespace(
        security=SimpleNamespace(
            require_authorization=require_authorization,
            allowed_targets=allowed_targets or [],
            allow_private_targets=allow_private_targets,
        )
    )


def _mock_public_dns(monkeypatch, address="93.184.216.34"):
    monkeypatch.setattr(
        "utils.security.socket.getaddrinfo",
        lambda *args, **kwargs: [(2, 1, 6, "", (address, 0))],
    )


def test_enforce_target_authorization_blocks_private_by_default():
    with pytest.raises(ValueError):
        enforce_target_authorization("127.0.0.1", _config())


def test_enforce_target_authorization_allows_private_when_opted_in():
    config = _config(allow_private_targets=True)
    assert enforce_target_authorization("192.168.1.1", config) == "192.168.1.1"


def test_enforce_target_authorization_respects_allowlist(monkeypatch):
    _mock_public_dns(monkeypatch)
    config = _config(allow_private_targets=True, allowed_targets=["example.com"])
    assert enforce_target_authorization("example.com", config) == "example.com"
    with pytest.raises(ValueError):
        enforce_target_authorization("other.com", config)


def test_enforce_target_authorization_ignores_allowlist_when_auth_not_required(monkeypatch):
    _mock_public_dns(monkeypatch)
    config = _config(require_authorization=False, allowed_targets=["example.com"], allow_private_targets=True)
    assert enforce_target_authorization("anything.example", config) == "anything.example"


def test_enforce_target_authorization_handles_missing_security_config(monkeypatch):
    """A config object with no `security` attribute should fall back to safe defaults."""
    _mock_public_dns(monkeypatch)
    config = SimpleNamespace()
    with pytest.raises(ValueError):
        enforce_target_authorization("127.0.0.1", config)
    assert enforce_target_authorization("example.com", config) == "example.com"


def test_full_port_scan_requires_exact_allowlisted_host():
    config = _config(allow_private_targets=True, allowed_targets=["example.com"])

    assert enforce_full_port_scan_authorization("https://EXAMPLE.com:8443/path", config) == (
        "https://EXAMPLE.com:8443/path"
    )


def test_full_port_scan_rejects_missing_wildcard_and_cidr_allowlists():
    missing = _config(allow_private_targets=True)
    wildcard = _config(
        require_authorization=False,
        allow_private_targets=True,
        allowed_targets=["*.example.com"],
    )
    cidr = _config(allow_private_targets=True, allowed_targets=["203.0.113.0/24"])

    with pytest.raises(ValueError, match="exact host"):
        enforce_full_port_scan_authorization("example.com", missing)
    with pytest.raises(ValueError, match="exact host"):
        enforce_full_port_scan_authorization("sub.example.com", wildcard)
    with pytest.raises(ValueError, match="one host"):
        enforce_full_port_scan_authorization("203.0.113.0/24", cidr)


def test_full_port_scan_requires_allowlist_even_if_general_authorization_is_disabled():
    config = _config(
        require_authorization=False,
        allow_private_targets=True,
        allowed_targets=["example.com"],
    )

    assert enforce_full_port_scan_authorization("example.com", config) == "example.com"


def test_enforce_target_authorization_blocks_hostname_resolving_to_private_ip(monkeypatch):
    monkeypatch.setattr(
        "utils.security.socket.getaddrinfo",
        lambda *args, **kwargs: [(2, 1, 6, "", ("127.0.0.1", 0))],
    )
    with pytest.raises(ValueError, match="resolves to private/reserved"):
        enforce_target_authorization("example.com", _config())


def test_enforce_target_authorization_blocks_mixed_public_and_private_dns_answers(monkeypatch):
    monkeypatch.setattr(
        "utils.security.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (2, 1, 6, "", ("93.184.216.34", 0)),
            (2, 1, 6, "", ("10.0.0.5", 0)),
        ],
    )
    with pytest.raises(ValueError, match="10.0.0.5"):
        enforce_target_authorization("example.com", _config())


def test_enforce_target_authorization_fails_closed_when_hostname_does_not_resolve(monkeypatch):
    import socket

    def fail_resolution(*args, **kwargs):
        raise socket.gaierror("name resolution failed")

    monkeypatch.setattr("utils.security.socket.getaddrinfo", fail_resolution)
    with pytest.raises(ValueError, match="Could not resolve target host"):
        enforce_target_authorization("example.com", _config())


@pytest.mark.parametrize("target", [
    "https://example.com:8443/app", "http://example.com/app",
    "https://example.com.evil.test/app", "https://example.com/application",
])
def test_url_allowlist_rejects_wrong_authority_or_path(target):
    with pytest.raises(ValueError):
        validate_target(target, allowed_targets=["https://example.com/app"])


def test_url_allowlist_is_case_insensitive_for_authority():
    assert validate_target("https://EXAMPLE.COM/app", allowed_targets=["https://example.com/app"])


def test_subdomain_wildcard_is_boundary_aware():
    assert validate_target("https://api.example.com/", allowed_targets=["*.example.com"])
    for target in ("example.com", "attackerexample.com", "api.example.com.evil.test"):
        with pytest.raises(ValueError):
            validate_target(target, allowed_targets=["*.example.com"])
