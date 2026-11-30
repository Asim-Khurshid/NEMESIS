"""Security helpers for input validation and safe operating constraints."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterable
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from utils.config import NemesisConfig

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(?::\d+)?(?:/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]*)?$")


def normalize_target(target: str) -> str:
    """Strip whitespace and normalize a target string."""
    if not isinstance(target, str):
        raise TypeError("Target must be a string.")
    normalized = target.strip()
    if not normalized:
        raise ValueError("Target cannot be empty.")
    return normalized


# Domain labels that never leave the local machine/network, regardless of
# what a user types. These are blocked the same way private IPs are.
_LOCAL_DOMAIN_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa")
_LOCAL_DOMAIN_EXACT = {"localhost"}


def _extract_host(normalized: str) -> str:
    """Pull the bare host out of a URL, CIDR, IP, or domain target."""
    host = normalized
    if re.match(r"^https?://", host):
        host = re.sub(r"^https?://", "", host)
        host = host.split("/", 1)[0]
        host = host.rsplit(":", 1)[0] if host.count(":") == 1 or "]" in host else host
        host = host.strip("[]")
    elif "/" in host:
        host = host.split("/", 1)[0]
    return host


def is_private_or_reserved_host(host: str) -> bool:
    """True if a host is a loopback/private/link-local/reserved IP, or a
    well-known local-only domain (localhost, *.local, *.internal, ...).

    This is a best-effort, non-DNS-resolving check: it looks at the literal
    host string only. A domain that merely *resolves* to an internal IP at
    scan time (DNS rebinding) is not caught here - that would require a live
    lookup at validation time, which this helper intentionally does not do.
    """
    lowered = host.lower()
    if lowered in _LOCAL_DOMAIN_EXACT or lowered.endswith(_LOCAL_DOMAIN_SUFFIXES):
        return True

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False

    return bool(
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def is_private_or_reserved_network(cidr: str) -> bool:
    """True if a CIDR range falls entirely within private/reserved space."""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return bool(
        network.is_private
        or network.is_loopback
        or network.is_link_local
        or network.is_reserved
        or network.is_multicast
        or network.is_unspecified
    )


def validate_target(
    target: str,
    *,
    allowed_targets: Iterable[str] | None = None,
    allow_private: bool = True,
) -> str:
    """Validate a target string and optional allow-list restrictions.

    Accepts domains, IPs, CIDR ranges, and URL forms. If an allow-list is
    provided, the target must match at least one allow-listed item. Bare-host
    entries authorize that host across URL forms; URL entries limit matching
    to their scheme, authority, and path subtree.

    allow_private controls whether loopback/private/link-local/reserved
    hosts (127.0.0.1, 10.x.x.x, 192.168.x.x, localhost, *.local, ...) are
    accepted. It defaults to True so this function's existing behavior is
    unchanged for direct callers; CLI commands should call
    enforce_target_authorization() instead, which derives this from config
    so private targets are rejected unless the operator opts in (lab/local
    pentests against RFC1918 ranges are a normal, legitimate use case - this
    is a default-safe opt-out, not a hard block).
    """
    normalized = normalize_target(target)

    if re.match(r"^https?://", normalized):
        if not _URL_RE.match(normalized):
            raise ValueError(f"Invalid target URL: {target!r}")
    elif "/" in normalized:
        try:
            ipaddress.ip_network(normalized, strict=False)
        except ValueError as exc:  # pragma: no cover - defensive branch
            raise ValueError(f"Invalid target CIDR: {target!r}") from exc
        if not allow_private and is_private_or_reserved_network(normalized):
            raise ValueError(
                f"Target {target!r} is a private/reserved network range. "
                "Set security.allow_private_targets = true in nemesis.toml "
                "to scan internal/lab ranges."
            )
    elif _IP_RE.match(normalized):
        try:
            ipaddress.ip_address(normalized)
        except ValueError as exc:  # pragma: no cover - defensive branch
            raise ValueError(f"Invalid target IP: {target!r}") from exc
    elif _DOMAIN_RE.match(normalized):
        pass
    else:
        raise ValueError(f"Invalid target value: {target!r}")

    if not allow_private and is_private_or_reserved_host(_extract_host(normalized)):
        raise ValueError(
            f"Target {target!r} resolves to a private/loopback/reserved host. "
            "Set security.allow_private_targets = true in nemesis.toml "
            "to scan internal/lab targets."
        )

    if allowed_targets:
        allowlist = [normalize_target(item) for item in allowed_targets if item and item.strip()]
        if not allowlist:
            return normalized

        normalized_host = _extract_host(normalized).lower().rstrip(".")
        normalized_url = urlsplit(normalized) if normalized.startswith(("http://", "https://")) else None
        for allowed in allowlist:
            if allowed == normalized:
                return normalized
            # Explicit subdomain wildcards only: *.example.com does not
            # authorize example.com or attackerexample.com.
            if allowed.startswith("*."):
                suffix = allowed[1:].lower()
                if normalized_host.endswith(suffix) and len(normalized_host) > len(suffix):
                    return normalized
                continue
            if allowed.startswith(("http://", "https://")):
                if normalized_url is None:
                    continue
                scope = urlsplit(allowed)
                # Compare parsed authorities, never string prefixes: a URL
                # on another port, host or scheme is outside the scope.
                if (normalized_url.scheme.lower(), normalized_url.netloc.lower()) != (
                    scope.scheme.lower(), scope.netloc.lower()
                ):
                    continue
                scope_path = scope.path.rstrip("/") or "/"
                target_path = normalized_url.path or "/"
                if scope_path == "/" or target_path == scope_path or target_path.startswith(scope_path + "/"):
                    return normalized
                continue
            allowed_host = _extract_host(allowed).lower().rstrip(".")
            if allowed_host and allowed_host == normalized_host:
                return normalized
            try:
                if "/" in allowed and "/" in normalized:
                    allowed_network = ipaddress.ip_network(allowed, strict=False)
                    normalized_network = ipaddress.ip_network(normalized, strict=False)
                    if normalized_network.subnet_of(allowed_network):
                        return normalized
            except (ValueError, TypeError):
                pass

        raise ValueError(f"Target {normalized!r} is not authorized by the configured allow list.")

    return normalized


def enforce_target_authorization(target: str, config: NemesisConfig | object) -> str:
    """Validate a target against the loaded NemesisConfig's security settings.

    This is the single entry point CLI commands should call before acting on
    a user-supplied target/range. Previously only the dashboard API called
    validate_target() - the CLI commands (scout, vuln, dirbrute, tech,
    spider, netmap, pentest) passed targets straight through, so the
    security.allowed_targets allow-list and private-target protection only
    applied when a scan was launched from the web dashboard, not from the
    command line. This closes that gap.

    - security.require_authorization (default True) + a non-empty
      security.allowed_targets list restricts targets to that allow-list.
      An empty allowed_targets list means "no allow-list configured" and is
      not itself a restriction (unauthorized use is still the operator's
      responsibility - this tool cannot verify real-world authorization).
    - security.allow_private_targets (default False) controls whether
      loopback/private/link-local/reserved hosts are accepted. Domain
      targets are resolved before starting; if any answer is private, or
      DNS resolution fails, the target is rejected. This preflight cannot
      prevent DNS rebinding between validation and the later connection.

    Raises ValueError with a message safe to print directly to the user.
    """
    security_cfg = getattr(config, "security", None)
    require_auth = bool(getattr(security_cfg, "require_authorization", True)) if security_cfg else True
    allowed = list(getattr(security_cfg, "allowed_targets", []) or []) if security_cfg else []
    allow_private = bool(getattr(security_cfg, "allow_private_targets", False)) if security_cfg else False

    validated = validate_target(
        target,
        allowed_targets=allowed if require_auth else None,
        allow_private=allow_private,
    )
    if not allow_private:
        host = _extract_host(validated)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            try:
                addresses = {
                    str(sockaddr[0]) for _, _, _, _, sockaddr in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
                }
            except socket.gaierror as exc:
                raise ValueError(f"Could not resolve target host {host!r}; scan was not started.") from exc

            if not addresses:
                raise ValueError(f"Target host {host!r} resolved to no addresses; scan was not started.")

            blocked = sorted(address for address in addresses if is_private_or_reserved_host(address))
            if blocked:
                raise ValueError(
                    f"Target host {host!r} resolves to private/reserved address(es): {', '.join(blocked)}. "
                    "Set security.allow_private_targets = true only for authorized internal/lab scans."
                )

    return validated


def enforce_full_port_scan_authorization(target: str, config: NemesisConfig | object) -> str:
    """Require an exact, single-host allow-list entry for a full TCP scan."""
    security_cfg = getattr(config, "security", None)
    allowed = list(getattr(security_cfg, "allowed_targets", []) or []) if security_cfg else []
    if not allowed:
        raise ValueError(
            "Full port scans require an exact host in security.allowed_targets. "
            "Add a host you are authorized to test in nemesis.toml."
        )

    validated = enforce_target_authorization(target, config)
    if not re.match(r"^https?://", validated, re.IGNORECASE) and "/" in validated:
        raise ValueError("Full port scans support one host at a time; CIDR ranges are not allowed.")

    target_host = _extract_host(validated).lower().rstrip(".")
    for entry in allowed:
        if not isinstance(entry, str):
            continue
        try:
            candidate = validate_target(entry, allow_private=True)
        except (TypeError, ValueError):
            continue

        if re.match(r"^https?://", candidate, re.IGNORECASE):
            parsed = urlsplit(candidate)
            if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
                continue
        elif "/" in candidate or "*" in candidate:
            continue

        allowed_host = _extract_host(candidate).lower().rstrip(".")
        if target_host and allowed_host == target_host:
            return validated

    raise ValueError(
        "Full port scans require an exact host entry (not a wildcard or CIDR) "
        "in security.allowed_targets."
    )


def get_dashboard_token(config: NemesisConfig | object) -> str:
    """Read the configured dashboard token, including env fallback."""
    from os import getenv

    dashboard_config = getattr(config, "dashboard", None)
    token = ""
    if dashboard_config is not None:
        token = getattr(dashboard_config, "auth_token", "") or ""
    if not token:
        token = getenv("NEMESIS_DASHBOARD_TOKEN", "")
    return token.strip()
