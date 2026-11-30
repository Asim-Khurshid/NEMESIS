"""
NEMESIS-CLI Async Scanner Engine
=============================
High-performance async reconnaissance engine.

Features:
- Bounded async port scanning (up to 200 concurrent connections)
- Subdomain enumeration with aiodns
- HTTP service probing with httpx
- WHOIS lookups with threading fallback
"""

import asyncio
import hashlib
import re
import socket
import ssl
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import httpx

from models.target import (
    DomainInfo,
    HttpService,
    PortInfo,
    ReconResult,
    Target,
    TargetType,
    WhoisInfo,
)
from modules.techdetect import match_technologies
from utils.async_helpers import run_in_thread
from utils.config import NemesisConfig
from utils.logger import ScanProgress, console, get_logger
from utils.http_scope import get_scoped_redirects
from utils.portscan import scan_ports as fast_scan_ports
from utils.resilience import CircuitBreaker, TokenBucketRateLimiter
from utils.security import enforce_full_port_scan_authorization, validate_target

# Original curated priority list (297 entries). Kept first, in this order, so
# "top-N" still means "the N most useful ports".
_PRIORITY_LIST = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    443,
    445,
    993,
    995,
    1723,
    3306,
    3389,
    5432,
    5900,
    8080,
    8443,
    8888,
    # Extended list
    20,
    26,
    37,
    49,
    69,
    79,
    81,
    82,
    83,
    84,
    85,
    88,
    89,
    90,
    99,
    100,
    106,
    109,
    113,
    119,
    125,
    144,
    146,
    161,
    162,
    163,
    179,
    199,
    211,
    212,
    222,
    254,
    255,
    256,
    259,
    264,
    280,
    301,
    306,
    311,
    340,
    366,
    389,
    406,
    407,
    416,
    417,
    425,
    427,
    444,
    458,
    464,
    465,
    481,
    497,
    500,
    512,
    513,
    514,
    515,
    524,
    541,
    543,
    544,
    545,
    548,
    554,
    555,
    563,
    587,
    593,
    616,
    617,
    625,
    631,
    636,
    646,
    648,
    666,
    667,
    668,
    683,
    687,
    691,
    700,
    705,
    711,
    714,
    720,
    722,
    726,
    749,
    765,
    777,
    783,
    787,
    800,
    801,
    808,
    843,
    873,
    880,
    888,
    898,
    900,
    901,
    902,
    903,
    911,
    912,
    981,
    987,
    990,
    992,
    999,
    1000,
    1001,
    1007,
    1009,
    1010,
    1011,
    1021,
    1022,
    1023,
    1024,
    1025,
    1026,
    1027,
    1028,
    1029,
    1030,
    1031,
    1032,
    1033,
    1034,
    1035,
    1036,
    1037,
    1038,
    1039,
    1040,
    1041,
    1042,
    1043,
    1044,
    1045,
    1046,
    1047,
    1048,
    1049,
    1050,
    1051,
    1052,
    1053,
    1054,
    1055,
    1056,
    1057,
    1058,
    1059,
    1060,
    1061,
    1062,
    1063,
    1064,
    1065,
    1066,
    1067,
    1068,
    1069,
    1070,
    1071,
    1072,
    1073,
    1074,
    1075,
    1076,
    1077,
    1078,
    1079,
    1080,
    1081,
    1082,
    1083,
    1084,
    1085,
    1434,
    1521,
    1583,
    1720,
    1812,
    1813,
    2000,
    2001,
    2049,
    2121,
    2181,
    2222,
    2375,
    2376,
    2379,
    2380,
    3000,
    3001,
    3128,
    3268,
    3269,
    3333,
    4000,
    4001,
    4443,
    4444,
    4567,
    5000,
    5001,
    5353,
    5555,
    5601,
    5672,
    6000,
    6379,
    6443,
    6666,
    7000,
    7001,
    7070,
    7777,
    8000,
    8001,
    8008,
    8009,
    8010,
    8081,
    8082,
    8083,
    8084,
    8085,
    8086,
    8087,
    8088,
    8089,
    8090,
    8091,
    8181,
    8222,
    8333,
    8444,
    8800,
    8880,
    8881,
    8899,
    9000,
    9001,
    9002,
    9003,
    9009,
    9043,
    9060,
    9080,
    9090,
    9091,
    9200,
    9300,
    9443,
    9999,
    10000,
    10443,
    11211,
    27017,
    27018,
    28017,
    50000,
    50070,
    50075,
]

# Extra well-known service ports above 1024 (databases, queues, admin panels,
# containers/orchestration, IoT/ICS, game/voice, dev servers...).
_EXTRA_SERVICE_PORTS = [
    1080, 1099, 1194, 1311, 1434, 1521, 1522, 1604, 1720, 1723, 1755, 1801, 1883, 1900,
    2000, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2181, 2222, 2375, 2376, 2379, 2380,
    2483, 2484, 2525, 3000, 3128, 3260, 3268, 3269, 3333, 3478, 3632, 4000, 4040, 4243,
    4369, 4444, 4505, 4506, 4567, 4711, 4786, 4848, 4899, 5000, 5001, 5060, 5061, 5222,
    5269, 5280, 5353, 5357, 5431, 5555, 5601, 5631, 5666, 5672, 5800, 5984, 5985, 5986,
    6443, 6697, 6881, 7000, 7001, 7002, 7070, 7077, 7199, 7474, 7547, 7687, 7777,
    8161, 8180, 8181, 8200, 8222, 8300, 8383, 8500, 8600, 8686, 8761, 8800, 8834, 8880,
    8888, 8983, 9000, 9042, 9043, 9060, 9080, 9090, 9091, 9100, 9200, 9300, 9418, 9443,
    9500, 9600, 9800, 9981, 9999, 10000, 10001, 10050, 10051, 10250, 10255, 11211, 11300,
    12345, 13720, 15672, 16992, 17000, 18080, 19999, 20000, 20547, 25565, 27015, 27017,
    27018, 27019, 28017, 30000, 31337, 32400, 32764, 33060, 37777, 44818, 47808, 49152,
    49153, 49154, 49155, 49156, 49157, 50090, 55555, 60000,
    *range(6000, 6011), *range(6660, 6670), *range(8000, 8101),
]


def _build_common_ports() -> list[int]:
    """Priority list first (original order), then the rest of 1-1024 and the
    extra service ports in ascending order."""
    seen: set[int] = set()
    ordered: list[int] = []
    for port in _PRIORITY_LIST:
        if port not in seen:
            seen.add(port)
            ordered.append(port)
    rest = sorted((set(range(1, 1025)) | set(_EXTRA_SERVICE_PORTS)) - seen)
    return ordered + rest


# "common" preset: every well-known port (1-1024) + curated service ports
# (>1000 ports total, was 297). "full"/"all" scans 1-65535.
COMMON_PORTS = _build_common_ports()
# Retain the old import names for consumers that used the constants directly.
TOP_1000_PORTS = COMMON_PORTS
PRIORITY_PORTS = list(dict.fromkeys(_PRIORITY_LIST))

# Common service signatures
SERVICE_SIGNATURES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpc",
    135: "msrpc",
    139: "netbios",
    143: "imap",
    443: "https",
    445: "smb",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
    27017: "mongodb",
    # cPanel/WHM control-panel ports. These are extremely common on shared
    # hosting and university/organisation web infrastructure, but several of
    # them collide with unrelated IANA-registered service names in the
    # system's /etc/services (e.g. 2086 resolves to "gnunet" via
    # socket.getservbyport), which previously produced a misleading or empty
    # Service column in reports for very ordinary cPanel deployments.
    2082: "cpanel",
    2083: "cpanel-ssl",
    2086: "whm",
    2087: "whm-ssl",
    2095: "webmail",
    2096: "webmail-ssl",
    9000: "php-fpm",
    9090: "http-alt",
    10000: "webmin",
}


# A scan covering more than this many ports needs the same exact-host
# authorization as "full" (so "1-65535" can't sidestep the guard).
FULL_SCAN_THRESHOLD = 10_000


def parse_port_spec(ports: str) -> list[int]:
    """
    Parse a port specification into a sorted-or-curated list of ports.

    Accepts: "common" (well-known 1-1024 + curated service ports, 1300+),
    the legacy "top-1000" alias, "full"/"all" (1-65535), "top-N" (the N most
    useful ports), or comma-separated ports and ranges like "22,80,8000-8100".
    Raises ValueError on invalid input.
    """
    spec = (ports or "").strip().lower().replace(" ", "")
    if not spec:
        raise ValueError("empty port specification")
    if spec in {"common", "top-1000"}:
        return list(COMMON_PORTS)
    if spec in {"full", "all"}:
        return list(range(1, 65536))
    if spec.startswith("top-"):
        try:
            count = int(spec.split("-", 1)[1])
        except ValueError:
            raise ValueError(f"invalid port spec: {ports!r}")
        if count <= 0:
            raise ValueError(f"invalid port count in spec: {ports!r}")
        if count > len(COMMON_PORTS):
            raise ValueError(f"top-N exceeds the {len(COMMON_PORTS)} ports in the common preset")
        return COMMON_PORTS[:count]
    parsed: set[int] = set()
    for token in spec.split(","):
        if not token:
            continue
        try:
            if "-" in token:
                lo_s, hi_s = token.split("-", 1)
                lo, hi = int(lo_s), int(hi_s)
                if lo > hi:
                    raise ValueError(f"invalid port range: {token!r}")
                if not (1 <= lo and hi <= 65535):
                    raise ValueError(f"port out of range (1-65535): {token!r}")
                parsed.update(range(lo, hi + 1))
            else:
                port = int(token)
                if not 1 <= port <= 65535:
                    raise ValueError(f"port out of range (1-65535): {token!r}")
                parsed.add(port)
        except ValueError as exc:
            if "port" in str(exc) and ("range" in str(exc)):
                raise
            raise ValueError(f"invalid port: {token!r}")
    if not parsed:
        raise ValueError(f"invalid port spec: {ports!r}")
    return sorted(parsed)


def is_full_port_spec(ports: str) -> bool:
    """True when the spec is "full"/"all" or otherwise covers a huge range."""
    try:
        return len(parse_port_spec(ports)) > FULL_SCAN_THRESHOLD
    except ValueError:
        return False


def _service_name(port: int) -> str | None:
    name = SERVICE_SIGNATURES.get(port)
    if name:
        return name
    try:
        return socket.getservbyport(port, "tcp")
    except (OSError, OverflowError):
        return None


class ReconEngine:
    """
    High-performance async reconnaissance engine.

    Usage:
        engine = ReconEngine(config)
        results = await engine.run_recon("example.com", ports="common")
    """

    def __init__(self, config: NemesisConfig):
        self.config = config
        self.logger = get_logger()
        # DNS lookups in _enumerate_subdomains run via loop.run_in_executor().
        # The default executor is capped at min(32, os.cpu_count()+4) workers,
        # so with max_concurrent_dns set well above that (e.g. 200+) most
        # lookups were actually queuing behind a much smaller real thread
        # pool - the semaphore allowed 200 "in flight" but only a handful
        # could physically run at once. A dedicated pool sized to
        # max_concurrent_dns removes that hidden bottleneck.
        self._dns_executor = ThreadPoolExecutor(
            max_workers=max(32, self.config.scanner.max_concurrent_dns),
            thread_name_prefix="nemesis-dns",
        )
        if not self.config.scanner.verify_ssl:
            # Self-signed certificates are common in authorized test
            # environments, but disabling verification is an explicit
            # opt-in and should never be silent.
            self.logger.warning(
                "TLS certificate verification is disabled (scanner.verify_ssl=false) - "
                "HTTPS responses from targets are not authenticated. "
                "Set scanner.verify_ssl=true in nemesis.toml if this is unintended."
            )

    async def run_recon(
        self,
        target: str,
        ports: str = "common",
        run_subdomains: bool = True,
        run_whois: bool = True,
        run_http: bool = True,
    ) -> ReconResult:
        """
        Run complete reconnaissance on target.

        Args:
            target: Domain or IP address
            ports: Port specification (common, full, comma-separated)
            run_subdomains: Run subdomain enumeration
            run_whois: Run WHOIS lookup
            run_http: Probe HTTP services

        Returns:
            ReconResult with all findings
        """
        # Create target object
        target_obj = Target.from_string(target)
        result = ReconResult(target=target_obj)

        self.logger.info(f"Starting recon on {target}")
        console.print(f"[dim]Target type: {target_obj.type.value}[/dim]")

        # Full-range scans require explicit authorization for this exact host,
        # even when ordinary scans are configured without an allow-list.
        port_list = self._parse_ports(ports)
        if is_full_port_spec(ports):
            enforce_full_port_scan_authorization(target, self.config)

        # Build task list
        tasks = []

        # Port scan
        console.print(f"[dim]Scanning {len(port_list)} ports...[/dim]")
        port_host = target_obj.identifier
        if target_obj.type == TargetType.URL:
            from urllib.parse import urlsplit

            port_host = urlsplit(target_obj.identifier).hostname or target_obj.identifier
        # A URL path allow-list must not silently authorize a host-wide TCP
        # port scan. When an allow-list is configured, require the *host* to
        # be allowed separately (for example `example.test` rather than only
        # `https://example.test/app`). Also protect direct ReconEngine calls
        # that bypass CLI/dashboard target validation.
        security = self.config.security
        if security.require_authorization and security.allowed_targets:
            validate_target(
                target, allowed_targets=security.allowed_targets,
                allow_private=security.allow_private_targets,
            )
            if target_obj.type == TargetType.URL:
                try:
                    validate_target(
                        port_host, allowed_targets=security.allowed_targets,
                        allow_private=security.allow_private_targets,
                    )
                except ValueError as exc:
                    raise ValueError(
                        "Recon port scans require host-level authorization in security.allowed_targets; "
                        "a path-scoped URL alone does not permit host-wide port probing."
                    ) from exc
        tasks.append(("ports", self._scan_ports(port_host, port_list, result)))

        # Subdomain enumeration (only for domains)
        if run_subdomains and target_obj.type == TargetType.DOMAIN:
            console.print("[dim]Enumerating subdomains...[/dim]")
            tasks.append(("subdomains", self._enumerate_subdomains(target_obj.identifier, result)))

        # WHOIS lookup
        if run_whois:
            console.print("[dim]Running WHOIS lookup...[/dim]")
            tasks.append(("whois", self._whois_lookup(port_host, result)))

        # Run all tasks in parallel
        task_results = await asyncio.gather(
            *(coro for _, coro in tasks),
            return_exceptions=True,
        )
        for (task_name, _), task_result in zip(tasks, task_results):
            if isinstance(task_result, asyncio.CancelledError):
                raise task_result
            if isinstance(task_result, Exception):
                message = f"{task_name} task failed: {task_result}"
                result.errors.append(message)
                self.logger.error(message)

        # HTTP probing (after port scan to check discovered HTTP ports)
        if run_http and result.open_ports:
            console.print("[dim]Probing HTTP services...[/dim]")
            await self._probe_http(port_host, result)

        # Complete the scan
        result.complete()
        self.logger.info(f"Recon complete in {result.duration_seconds:.1f}s")

        return result

    def _parse_ports(self, ports: str) -> list[int]:
        """Parse a port spec (see `parse_port_spec`)."""
        return parse_port_spec(ports)

    async def _scan_ports(self, host: str, ports: list[int], result: ReconResult) -> None:
        """
        Fast TCP port scan (see utils/portscan.py).

        Uses naabu when installed and the scan is large, otherwise a
        pure-Python non-blocking connect scanner that resolves the host once,
        reuses raw sockets and runs thousands of probes concurrently.
        Failures are categorised so "target has no open ports" can be told
        apart from "this machine can't reach the target" (see
        `_recover_zero_ports`).
        """
        cfg = self.config.scanner
        with ScanProgress("Port Scanning", len(ports)) as progress:
            outcome = await fast_scan_ports(
                host,
                ports,
                backend=cfg.port_backend,
                concurrency=cfg.max_concurrent_ports,
                timeout=cfg.port_timeout,
                rate=cfg.port_rate_limit,
                on_progress=progress.advance,
            )

        for port in outcome.open_ports:
            result.open_ports.append(PortInfo(port=port, state="open", service=_service_name(port)))
        failure_counts = outcome.failures

        result.ports_scanned = len(ports)
        self.logger.info(f"Found {len(result.open_ports)} open ports ({outcome.backend} backend)")

        if not result.open_ports and ports and outcome.backend == "connect":
            await self._recover_zero_ports(host, ports, failure_counts, result)

        # Best-effort banner grab. PortInfo.banner/version were previously
        # never populated for a normal connect scan (only the unrelated
        # HTTP-fallback recovery path set a synthetic banner), so every open
        # port showed "-" for both columns in reports even for protocols
        # (SSH/FTP/SMTP/POP3/IMAP) that announce themselves immediately on
        # connect. TLS/HTTP(S)-style ports are skipped here: a plaintext read
        # against them just times out, and their Server header is already
        # captured separately by the HTTP probing phase.
        if result.open_ports:
            await self._grab_banners(host, result.open_ports)

    # Service labels that imply the port needs a TLS handshake or an HTTP
    # request before anything readable comes back - a bare plaintext read
    # against these would only waste the banner-grab timeout.
    _BANNER_SKIP_SERVICES = {
        "http",
        "https",
        "http-proxy",
        "https-alt",
        "cpanel",
        "cpanel-ssl",
        "whm",
        "whm-ssl",
        "webmail",
        "webmail-ssl",
    }

    async def _grab_banners(self, host: str, open_ports: list[PortInfo]) -> None:
        """Populate `banner` (and a parsed `version` where recognisable) for
        open ports whose service commonly greets a client on connect."""
        candidates = [p for p in open_ports if (p.service or "") not in self._BANNER_SKIP_SERVICES]
        if not candidates:
            return

        # Bounded by the scanner's own configured connection concurrency (not
        # just an internal constant), so a caller who has deliberately capped
        # max_concurrent_ports (e.g. on a rate-limited or monitored network)
        # gets that same cap honoured here rather than a second, independent
        # burst of concurrent sockets right after the port scan.
        max_concurrency = max(1, min(self.config.scanner.max_concurrent_ports, 50, len(candidates)))
        semaphore = asyncio.Semaphore(max_concurrency)
        timeout = max(self.config.scanner.port_timeout * 2, 1.5)

        async def grab(port_info: PortInfo) -> None:
            async with semaphore:
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port_info.port), timeout=timeout
                    )
                except (TimeoutError, ConnectionError, OSError):
                    return
                try:
                    data = await asyncio.wait_for(reader.read(256), timeout=timeout)
                except (TimeoutError, ConnectionError, OSError):
                    data = b""
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except (ConnectionError, OSError):
                        pass
                if not data:
                    return
                text = data.decode("utf-8", errors="replace").strip().splitlines()
                if not text:
                    return
                first_line = text[0].strip()
                if not first_line:
                    return
                port_info.banner = first_line[:200]
                version_match = re.match(r"^(SSH-[\d.]+-\S+)", first_line)
                if version_match:
                    port_info.version = version_match.group(1)

        await asyncio.gather(*(grab(p) for p in candidates), return_exceptions=True)

    # Small, curated set of commonly-open ports used by every recovery pass
    # below, so retries stay quick and don't themselves look like a scan.
    _PRIORITY_PORTS = [80, 443, 8080, 8443, 22, 21, 25, 110, 143, 3306, 3389, 445, 23, 53, 993, 995]

    def _priority_ports(self, ports: list[int]) -> list[int]:
        """The commonly-open ports from `ports`, or the first 15 if none of
        the curated list was in the original request (e.g. a custom spec)."""
        subset = [p for p in self._PRIORITY_PORTS if p in ports]
        return subset or ports[:15]

    async def _quick_port_probe(
        self, host: str, ports: list[int], *, concurrency: int, timeout: float
    ) -> list[PortInfo]:
        """A small, standalone connect-probe used by recovery passes -
        deliberately separate from `_scan_ports` so it can run at a very
        different (gentler, slower) concurrency/timeout without touching the
        main scan's bookkeeping."""
        semaphore = asyncio.Semaphore(concurrency)
        found: list[PortInfo] = []

        async def probe(port: int) -> None:
            async with semaphore:
                try:
                    _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
                    writer.close()
                    await writer.wait_closed()
                    found.append(PortInfo(port=port, state="open", service=SERVICE_SIGNATURES.get(port)))
                except (TimeoutError, ConnectionRefusedError, OSError):
                    pass

        await asyncio.gather(*(probe(p) for p in ports), return_exceptions=True)
        return found

    async def _resolve_cname(self, full_domain: str, *, timeout: float) -> str | None:
        """Best-effort CNAME lookup for a resolved subdomain.

        DomainInfo.cname was always None - no code path ever populated it, so
        the "CNAME" column in generated reports was unconditionally empty. No
        DNS library (dnspython/aiodns) is a project dependency, so this uses
        only the standard library: socket.gethostbyname_ex's first element is
        the resolver's canonical name for the query, which for a name that is
        actually a CNAME is the alias target (e.g. a subdomain pointed at a
        CDN or SaaS host). Returns None (not an error) when the name has no
        CNAME, i.e. the canonical name is the queried name itself.
        """
        loop = asyncio.get_running_loop()
        try:
            canonical, _aliases, _ips = await asyncio.wait_for(
                loop.run_in_executor(self._dns_executor, socket.gethostbyname_ex, full_domain),
                timeout=timeout,
            )
        except (TimeoutError, socket.gaierror, socket.herror, OSError):
            return None
        canonical = (canonical or "").rstrip(".")
        if canonical and canonical.lower() != full_domain.lower():
            return canonical
        return None

    def _handshake_tls(self, host: str, port: int, *, timeout: float, verify: bool) -> dict[str, Any]:
        """Blocking TLS handshake (run off the event loop) that returns the
        negotiated protocol/cipher and, when the chain validates, the leaf
        certificate's subject/issuer/validity/SAN. Raises on any failure -
        callers decide whether to retry unverified or give up.
        """
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                der_cert = tls_sock.getpeercert(binary_form=True)
                cipher = tls_sock.cipher()
                protocol = tls_sock.version()  # capture before closing TLS socket

        info: dict[str, Any] = {
            "protocol": protocol,
            "cipher": cipher[0] if cipher else None,
            "validated": verify,
        }

        def _dn(rdns: Any) -> str | None:
            parts = [f"{k}={v}" for rdn in (rdns or ()) for k, v in rdn]
            return ", ".join(parts) if parts else None

        if cert:
            info["subject"] = _dn(cert.get("subject"))
            info["issuer"] = _dn(cert.get("issuer"))
            info["not_before"] = cert.get("notBefore")
            info["not_after"] = cert.get("notAfter")
            san = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
            if san:
                info["san"] = san
        if der_cert:
            info["sha256_fingerprint"] = hashlib.sha256(der_cert).hexdigest()

        return info

    async def _get_tls_details(self, host: str, port: int, *, timeout: float) -> dict[str, Any] | None:
        """Best-effort TLS handshake details for an HTTPS endpoint.

        HttpService.tls_info was never populated anywhere in the probing
        path - httpx's response gives headers/body but exposes nothing
        about the TLS handshake itself, so the "TLS Details" column in
        generated reports always showed "Not recorded" even for services
        that served valid HTTPS. This performs a direct handshake via the
        stdlib `ssl` module to capture what a pentest report actually
        needs: negotiated protocol/cipher, and the leaf certificate's
        subject/issuer/validity/SAN. Tries a validating handshake first
        (so a normal, CA-trusted cert is reported as such); if that fails
        (self-signed, expired, hostname mismatch - all common and still
        worth reporting on an authorized test), it retries without
        validation so the protocol/cipher/certificate fields are still
        captured, flagged as unvalidated. Returns None only when the
        handshake fails outright (port doesn't speak TLS, unreachable).
        """
        loop = asyncio.get_running_loop()
        handshake_timeout = max(timeout, 1.5)

        for verify in (True, False):
            try:
                return await asyncio.wait_for(
                    loop.run_in_executor(
                        self._dns_executor,
                        lambda v=verify: self._handshake_tls(host, port, timeout=handshake_timeout, verify=v),
                    ),
                    timeout=handshake_timeout + 1,
                )
            except (TimeoutError, OSError, ssl.SSLError):
                continue
        return None

    async def _resolve_via_doh(self, name: str) -> str | None:
        """
        Resolve a hostname's A record via DNS-over-HTTPS (Google's JSON API)
        instead of the system resolver. Used as a fallback when the local
        resolver appears broken: DoH travels over normal HTTPS, so it often
        gets through captive portals/proxies/broken resolv.conf setups that
        break plain UDP/TCP DNS. Best-effort - returns None on any failure.
        """
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(
                    "https://dns.google/resolve",
                    params={"name": name, "type": "A"},
                )
            if resp.status_code != 200:
                return None
            data = resp.json()
            for answer in data.get("Answer", []) or []:
                if answer.get("type") == 1:  # A record
                    return answer.get("data")
        except Exception:
            pass
        return None

    async def _http_fallback_probe(self, host: str) -> PortInfo | None:
        """
        Application-level reachability check via HTTPS then HTTP, used when
        every raw TCP connect attempt failed. This catches the case where a
        proxy or egress rule allows normal web requests (which this helper
        uses, same as a browser or `curl` would) but blocks the raw sockets
        a port scanner opens - the exact gap between "curl works" and "the
        scanner finds nothing" that users hit behind restrictive networks.
        Any HTTP response at all (even a 403/404) counts as "reachable".
        """
        for scheme, port in (("https", 443), ("http", 80)):
            try:
                async with httpx.AsyncClient(
                    timeout=6.0,
                    verify=self.config.scanner.verify_ssl,
                    follow_redirects=False,  # reachability does not require following redirects
                ) as client:
                    resp = await client.get(f"{scheme}://{host}/")
                return PortInfo(
                    port=port,
                    state="open",
                    service=scheme,
                    banner=(
                        f"confirmed via HTTP(S) fallback probe (HTTP {resp.status_code}) - "
                        f"raw TCP connect to this host did not succeed, so this port's state "
                        f"is inferred from an application-level request, not a direct socket connect"
                    ),
                )
            except Exception:
                continue
        return None

    async def _recover_zero_ports(
        self, host: str, ports: list[int], failure_counts: "Counter[str]", result: ReconResult
    ) -> None:
        """
        Zero open ports from the primary pass is reported to the operator
        either way, but it's worth automatically trying a few different
        angles before accepting that at face value - a bulk async scan can
        come back empty for reasons that have nothing to do with the
        target's actual port state (broken local DNS, egress filtering, a
        proxy that only speaks HTTP(S), or the target/a WAF rate-limiting a
        burst of ~300 near-simultaneous connections). Each recovery pass is
        independent and cheap; any one of them finding something is reported
        back, and only if *all* of them come up empty does this fall back to
        a plain diagnostic explaining what to check by hand.
        """
        total = len(ports)
        dns_failures = failure_counts.get("DNS resolution failed", 0)
        network_failures = sum(v for k, v in failure_counts.items() if k.startswith("network error"))
        timeout_failures = failure_counts.get("no-response (filtered/firewalled)", 0)
        recovered_via: list[str] = []

        # Pass 1: local resolver looks broken - resolve via DNS-over-HTTPS
        # instead and retry a handful of common ports directly against the
        # IP (skipping the local resolver for the connect step too).
        if dns_failures and dns_failures >= total * 0.5:
            ip = await self._resolve_via_doh(host)
            if ip:
                console.print(f"[dim]Local DNS failed; DNS-over-HTTPS resolved {host} -> {ip}, retrying...[/dim]")
                found = await self._quick_port_probe(
                    ip, self._priority_ports(ports), concurrency=20, timeout=max(self.config.scanner.port_timeout, 3.0)
                )
                if found:
                    result.open_ports.extend(found)
                    recovered_via.append(
                        f"DNS-over-HTTPS resolved {host} to {ip} after your local resolver failed on it"
                    )

        # Pass 2: looks like filtering/rate-limiting rather than a real
        # "everything closed" result - retry a small port set slowly and
        # at very low concurrency, which a burst-triggered block wouldn't
        # trip the way the full bulk scan did.
        if not result.open_ports and (timeout_failures >= total * 0.5 or network_failures >= total * 0.5):
            priority = self._priority_ports(ports)
            console.print(f"[dim]Bulk scan found nothing; retrying {len(priority)} common ports slowly...[/dim]")
            found = await self._quick_port_probe(
                host, priority, concurrency=5, timeout=max(self.config.scanner.port_timeout * 3, 4.0)
            )
            if found:
                result.open_ports.extend(found)
                recovered_via.append(
                    "a slower, low-concurrency retry found open ports where the fast bulk scan did not "
                    "(consistent with the target or a WAF rate-limiting a burst of connections)"
                )

        # Pass 3: last resort - an application-level HTTP(S) request, which
        # goes through whatever a proxy/captive portal allows for normal web
        # traffic even when raw sockets are blocked.
        if not result.open_ports:
            probed = await self._http_fallback_probe(host)
            if probed:
                result.open_ports.append(probed)
                recovered_via.append(
                    "a plain HTTP(S) request reached the host even though raw TCP connects did not "
                    "(consistent with a proxy or firewall that only allows normal web traffic)"
                )

        if recovered_via:
            msg = (
                f"The initial scan found 0 open ports, but a recovery pass found "
                f"{len(result.open_ports)} by trying a different approach: {'; '.join(recovered_via)}. "
                f"Treat the port(s) above as lower-confidence than a normal direct-connect result."
            )
            result.warnings.append(msg)
            console.print(f"[green]✅ {msg}[/green]")
            self.logger.info(msg)
        else:
            self._warn_if_connectivity_broken(host, total, failure_counts, result)

    def _warn_if_connectivity_broken(
        self, host: str, total: int, failure_counts: "Counter[str]", result: ReconResult
    ) -> None:
        """
        Every recovery pass in `_recover_zero_ports` also came up empty -
        tell the operator *why* the scan still has nothing, with concrete
        commands to check by hand, instead of leaving it looking like a
        clean "all closed" result.
        """
        dns_failures = failure_counts.get("DNS resolution failed", 0)
        network_failures = sum(v for k, v in failure_counts.items() if k.startswith("network error"))
        timeout_failures = failure_counts.get("no-response (filtered/firewalled)", 0)

        if dns_failures >= total * 0.9:
            msg = (
                f"All {dns_failures}/{total} port probes failed to resolve {host!r} via DNS, and "
                f"DNS-over-HTTPS couldn't resolve it either. This looks like a local DNS/network "
                f"problem, not a real scan result - try `nslookup {host}` / `ping {host}` and check "
                f"your VPN, proxy, or /etc/resolv.conf before trusting a '0 open ports' result."
            )
        elif network_failures >= total * 0.9:
            detail = ", ".join(f"{k}={v}" for k, v in failure_counts.items() if k.startswith("network error"))
            msg = (
                f"All {network_failures}/{total} port probes failed with network errors ({detail}) "
                f"rather than timeouts or refusals, and the HTTP(S) fallback probe couldn't reach the "
                f"host either. This usually means this machine has no route to {host!r} at all "
                f"(offline, firewalled egress, VPN down) - check connectivity with "
                f"`curl -v http://{host}/` before trusting a '0 open ports' result."
            )
        elif timeout_failures >= total * 0.9:
            msg = (
                f"All {timeout_failures}/{total} port probes timed out with no response at all "
                f"(not 'refused'), and a slower retry plus an HTTP(S) fallback probe both also found "
                f"nothing. At this point {host!r} genuinely appears to be dropping everything from "
                f"this source - still worth a one-off sanity check with "
                f"`curl -v --max-time 5 http://{host}/` from a different network if you have doubts."
            )
        else:
            return

        result.warnings.append(msg)
        console.print(f"[yellow]⚠️  {msg}[/yellow]")
        self.logger.warning(msg)

    async def _enumerate_subdomains(self, domain: str, result: ReconResult) -> None:
        """
        Subdomain discovery: passive certificate-transparency lookup (crt.sh)
        merged with active DNS brute-forcing against the wordlist.

        The brute-force-only version of this used to come back near-zero for
        most real domains: it only ever tried ~90 hardcoded names, the
        configured `default_wordlist` was a bare filename that almost never
        resolved relative to the current directory (so the SecLists wordlist
        was silently never used), and DNS lookups had no timeout so a single
        non-responding name could stall the whole batch. crt.sh needs no API
        key, costs one HTTP request, and typically finds far more real
        subdomains than any static wordlist - so it runs first and its hits
        are merged with (deduplicated against) the brute-force results.
        """
        found: dict[str, DomainInfo] = {}

        # --- Passive sources: certificate transparency (crt.sh) + a second,
        # independent source (HackerTarget). Different services, different
        # outages/rate-limits, different coverage - running both and merging
        # means one being slow/down/blocked doesn't zero out passive recon.
        ct_names, ht_names = await asyncio.gather(
            self._crtsh_subdomains(domain),
            self._hackertarget_subdomains(domain),
        )
        passive_names = sorted(set(ct_names) | set(ht_names))

        # --- Active: DNS brute force against the wordlist ---
        wordlist = self._load_subdomain_wordlist()
        semaphore = asyncio.Semaphore(self.config.scanner.max_concurrent_dns)
        dns_timeout = self.config.scanner.subdomain_timeout
        loop = asyncio.get_running_loop()
        dns_failures = 0

        async def resolve(full_domain: str) -> DomainInfo | None:
            nonlocal dns_failures
            async with semaphore:
                try:
                    addrs = await asyncio.wait_for(
                        loop.run_in_executor(
                            self._dns_executor,
                            lambda: socket.getaddrinfo(full_domain, None, socket.AF_INET),
                        ),
                        timeout=dns_timeout,
                    )
                    if addrs:
                        ips = list(set(addr[4][0] for addr in addrs))
                        cname = await self._resolve_cname(full_domain, timeout=dns_timeout)
                        return DomainInfo(name=full_domain, resolved_ips=ips, cname=cname)
                except (TimeoutError, socket.gaierror, socket.herror, OSError):
                    dns_failures += 1
                return None

        brute_force_names = [f"{sub}.{domain}" for sub in wordlist]
        # Candidates already confirmed passively don't need a second lookup.
        to_resolve = [n for n in brute_force_names if n not in {c.lower() for c in passive_names}]

        checked = len(passive_names) + len(to_resolve)
        with ScanProgress("Subdomain Enum", checked) as progress:
            # Resolve the passive hits too, so we still report their IPs.
            tasks = [asyncio.ensure_future(resolve(name)) for name in (*passive_names, *to_resolve)]
            for coro in asyncio.as_completed(tasks):
                try:
                    r = await coro
                except Exception:
                    r = None
                if r is not None:
                    found[r.name.lower()] = r
                progress.advance(1)

        # Passive-source names that failed to resolve (stale cert, CNAME-only,
        # wildcard cert with no A record) are still useful intel - keep them,
        # just without resolved_ips.
        for name in passive_names:
            if name.lower() not in found:
                found[name.lower()] = DomainInfo(name=name)

        # Recovery pass: if the local resolver looks broadly broken (most of
        # the brute-force attempts failed to resolve, not "name doesn't
        # exist"), re-resolve a small priority subset via DNS-over-HTTPS,
        # which travels over normal HTTPS and gets through a lot of what
        # breaks plain DNS (captive portals, some proxies, bad resolv.conf).
        recovered_via_doh = 0
        if to_resolve and dns_failures >= len(to_resolve) * 0.7:
            priority_names = [n for n in to_resolve if n.split(".", 1)[0] in self._PRIORITY_SUBS][:20]
            if priority_names:
                console.print(
                    f"[dim]Most DNS brute-force lookups failed; retrying "
                    f"{len(priority_names)} common subdomains via DNS-over-HTTPS...[/dim]"
                )
                doh_results = await asyncio.gather(*(self._resolve_via_doh(n) for n in priority_names))
                for name, ip in zip(priority_names, doh_results):
                    if ip and name.lower() not in found:
                        found[name.lower()] = DomainInfo(name=name, resolved_ips=[ip])
                        recovered_via_doh += 1

        result.subdomains.extend(found.values())
        result.subdomains_checked = checked
        self.logger.info(
            f"Found {len(result.subdomains)} subdomains "
            f"({len(ct_names)} from crt.sh, {len(ht_names)} from HackerTarget, "
            f"{len(wordlist)} brute-force candidates, {recovered_via_doh} recovered via DoH)"
        )

        # Zero hits from every source is a near-impossible result for a real,
        # live domain - far more likely this machine's DNS/network is broken
        # than that the domain truly has not one resolvable subdomain.
        if not result.subdomains and to_resolve:
            msg = (
                f"0/{len(to_resolve)} brute-force candidates resolved and both crt.sh and "
                f"HackerTarget returned no names for {domain!r} (DNS-over-HTTPS recovery also found "
                f"nothing). For a live domain this almost always means local DNS resolution is "
                f"failing, not that the domain genuinely has zero subdomains - try "
                f"`nslookup www.{domain}` and check your VPN/proxy/resolv.conf."
            )
            result.warnings.append(msg)
            console.print(f"[yellow]⚠️  {msg}[/yellow]")
            self.logger.warning(msg)

    # Used to pick a small subset of the wordlist for the DNS-over-HTTPS
    # recovery pass - the names most likely to actually exist, so a 20-name
    # fallback pass still has a reasonable shot at finding something.
    _PRIORITY_SUBS = {
        "www",
        "mail",
        "api",
        "admin",
        "dev",
        "staging",
        "portal",
        "app",
        "vpn",
        "ftp",
        "webmail",
        "ns1",
        "ns2",
        "blog",
        "shop",
        "cdn",
        "static",
        "support",
        "test",
        "beta",
        "m",
        "cpanel",
        "autodiscover",
    }

    async def _crtsh_subdomains(self, domain: str) -> list[str]:
        """
        Query crt.sh's certificate-transparency JSON API for names seen in
        issued certs for *.domain. crt.sh is a shared, often-overloaded
        service that frequently responds slowly rather than being actually
        down, so a single timeout is retried once with a longer budget
        before giving up - best-effort either way: network issues, rate
        limits, or a persistently slow/empty response just mean we fall
        back to the other sources, never a hard failure of the recon run.
        """
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        last_error: Exception | None = None
        for attempt, extra_timeout in enumerate((5, 15)):  # one retry, longer budget
            try:
                async with httpx.AsyncClient(timeout=self.config.scanner.http_timeout + extra_timeout) as client:
                    resp = await client.get(url)
                if resp.status_code != 200 or not resp.text.strip():
                    self.logger.warning(
                        f"crt.sh returned status {resp.status_code} with "
                        f"{'an empty body' if not resp.text.strip() else 'a non-JSON body'} "
                        f"for {domain!r}."
                    )
                    return []
                data = resp.json()
                break
            except Exception as e:
                last_error = e
                if attempt == 0:
                    continue
                # Some httpx/anyio connection errors stringify to "" (their
                # message lives on a wrapped __cause__, not the exception
                # itself), which used to print as a blank, unhelpful warning.
                # Always include the exception's type so a DNS/connect/SSL/
                # proxy failure is at least nameable, even when str(e) is
                # empty.
                detail = str(last_error) or (repr(last_error.__cause__) if last_error.__cause__ else "")
                self.logger.warning(
                    f"crt.sh lookup failed after retry ({type(last_error).__name__}"
                    f"{': ' + detail if detail else ''}) for {domain!r} - "
                    f"falling back to other sources."
                )
                return []

        names: set[str] = set()
        for entry in data:
            value = entry.get("name_value", "")
            for name in value.split("\n"):
                name = name.strip().lower()
                if not name or "*" in name:
                    continue
                if name == domain or name.endswith(f".{domain}"):
                    names.add(name)
        return sorted(names)

    async def _hackertarget_subdomains(self, domain: str) -> list[str]:
        """
        Query HackerTarget's free hostsearch API (no key required) as a
        second, independent passive subdomain source alongside crt.sh. Its
        data comes from its own DNS/crawl datasets rather than certificate
        logs, so it often surfaces names crt.sh doesn't (and vice versa) -
        and crucially, it being slow/down/rate-limited doesn't take crt.sh
        down with it, or the other way around. Best-effort: any failure
        (including the API's own "error check" / rate-limit text responses,
        which come back as HTTP 200 but aren't real data) just means this
        source contributes nothing.
        """
        url = "https://api.hackertarget.com/hostsearch/"
        try:
            async with httpx.AsyncClient(timeout=self.config.scanner.http_timeout + 5) as client:
                resp = await client.get(url, params={"q": domain})
            text = resp.text.strip()
            if resp.status_code != 200 or not text or "error" in text.lower()[:40] or "API count exceeded" in text:
                return []
        except Exception as e:
            self.logger.warning(f"HackerTarget lookup failed ({type(e).__name__}) for {domain!r}.")
            return []

        names: set[str] = set()
        for line in text.splitlines():
            name = line.split(",", 1)[0].strip().lower()
            if name and (name == domain or name.endswith(f".{domain}")):
                names.add(name)
        return sorted(names)

    def _load_subdomain_wordlist(self) -> list[str]:
        """
        Load the subdomain brute-force wordlist.

        Resolution order:
        1. An explicit `scanner.default_wordlist` path that exists as given
           (absolute path, or relative to the current directory).
        2. The same name resolved through utils.wordlists' SecLists-aware
           lookup (this is what actually finds
           /usr/share/seclists/Discovery/DNS/... on a Kali-style box - the
           config value was previously compared only against the bare
           filename, which almost never exists relative to cwd, so this path
           was silently never taken).
        3. The bundled fallback list below.
        """
        configured = self.config.scanner.default_wordlist
        if configured:
            wordlist_path = Path(configured)
            if wordlist_path.exists():
                try:
                    with open(wordlist_path) as f:
                        lines = [line.strip() for line in f if line.strip()]
                    if lines:
                        return lines
                except OSError:
                    pass

            try:
                from utils.wordlists import get_wordlist_path

                resolved = get_wordlist_path(configured) or get_wordlist_path("subdomains")
                if resolved and Path(resolved).exists():
                    with open(resolved) as f:
                        lines = [line.strip() for line in f if line.strip()]
                    if lines:
                        return lines
            except Exception:
                pass

        # Bundled fallback common subdomains
        default_subs = [
            "www",
            "mail",
            "ftp",
            "localhost",
            "webmail",
            "smtp",
            "pop",
            "ns1",
            "webdisk",
            "ns2",
            "cpanel",
            "whm",
            "autodiscover",
            "autoconfig",
            "m",
            "imap",
            "test",
            "ns",
            "blog",
            "pop3",
            "dev",
            "www2",
            "admin",
            "forum",
            "news",
            "vpn",
            "ns3",
            "mail2",
            "new",
            "mysql",
            "old",
            "lists",
            "support",
            "mobile",
            "mx",
            "static",
            "docs",
            "beta",
            "shop",
            "sql",
            "secure",
            "demo",
            "cp",
            "calendar",
            "wiki",
            "web",
            "media",
            "email",
            "images",
            "img",
            "www1",
            "intranet",
            "portal",
            "video",
            "sip",
            "dns2",
            "api",
            "cdn",
            "stats",
            "cloud",
            "dns1",
            "ns4",
            "www3",
            "dns",
            "search",
            "staging",
            "server",
            "mx1",
            "chat",
            "wap",
            "labs",
            "crm",
            "help",
            "jobs",
            "bugs",
            "assets",
            "ec2",
            "git",
            "app",
            "svn",
            "ssh",
            "login",
            "data",
            "files",
            "backup",
            "monitoring",
        ]

        return default_subs

    @staticmethod
    def _whois_as_str_list(value: Any) -> list[str]:
        """Normalize a python-whois field to a list[str].

        The `whois` library is inconsistent across TLDs: a field like
        `status` or `name_servers` may come back as None, a single str,
        or a list/tuple/set of str. Calling ``list(some_str)`` (the old
        behaviour here) silently explodes a string into a list of its
        individual characters, which is the bug that produced
        "D, o, m, a, i, n, ..." for single-value WHOIS status fields in
        generated reports. This coerces every shape into a clean list.
        """
        if not value:
            return []
        if isinstance(value, str):
            return [value]
        if isinstance(value, (list, tuple, set)):
            return [str(v) for v in value if v]
        return [str(value)]

    @staticmethod
    def _whois_as_str(value: Any) -> str | None:
        """Normalize a python-whois date/scalar field to a single str.

        Some TLDs return `creation_date`/`expiration_date`/`updated_date`
        as a list of datetimes (multiple records) rather than a single
        value; take the earliest/first entry so the report shows one
        sensible value instead of a stringified Python list.
        """
        if value is None:
            return None
        if isinstance(value, (list, tuple)):
            value = next((v for v in value if v is not None), None)
            if value is None:
                return None
        return str(value)

    # Extra label patterns tried against the raw WHOIS text when the
    # `whois` library's own field didn't come back populated. The library
    # only ships TLD-specific parsers for a couple dozen gTLDs/ccTLDs (see
    # whois.parser.WhoisEntry.load); every other TLD - .pk among them,
    # which is why riphah.edu.pk's report showed Registrar/Organization/
    # Updated/Country/DNSSEC as "Not Available" - falls back to the base
    # class's generic ICANN-style regexes (plain "Registrar:", "Registrant
    # Organization:", ...), which many registries simply don't use. These
    # are additional, commonly-seen label spellings from other registries'
    # plain-text WHOIS formats; harmless to try everywhere since they only
    # fill in a field that was otherwise going to stay None.
    _WHOIS_FALLBACK_PATTERNS: dict[str, list[str]] = {
        "registrar": [r"Sponsoring Registrar: *(.+)", r"Sponsor: *(.+)", r"Registrar Name: *(.+)"],
        "org": [
            r"Registrant Organi[sz]ation: *(.+)",
            r"Organi[sz]ation: *(.+)",
            r"Registrant-Organi[sz]ation: *(.+)",
        ],
        "updated_date": [
            r"Last Updated On: *(.+)",
            r"Last Modified: *(.+)",
            r"Record last updated on *(.+)",
            r"Changed: *(.+)",
        ],
        "country": [r"Registrant-Country: *(.+)", r"Country: *(.+)"],
        "dnssec": [r"DNSSEC: *([\S]+)"],
    }

    def _whois_fallback_fields(self, raw_text: str, missing: dict[str, Any]) -> dict[str, str]:
        """Fill in whichever of `missing`'s None-valued keys a fallback
        pattern can find in `raw_text`. Returns only the fields it found.
        """
        found: dict[str, str] = {}
        for field, value in missing.items():
            if value:
                continue
            for pattern in self._WHOIS_FALLBACK_PATTERNS.get(field, []):
                match = re.search(pattern, raw_text, re.IGNORECASE)
                if match and match.group(1).strip():
                    found[field] = match.group(1).strip()
                    break
        return found

    async def _whois_lookup(self, target: str, result: ReconResult) -> None:
        """
        Run WHOIS lookup (in thread pool since whois library is blocking).
        """
        try:
            import whois

            # Run in thread pool
            whois_data = await run_in_thread(whois.whois, target)

            if whois_data:
                raw_text = getattr(whois_data, "text", None)

                registrar = self._whois_as_str(getattr(whois_data, "registrar", None))
                org = self._whois_as_str(getattr(whois_data, "org", None))
                updated_date = self._whois_as_str(getattr(whois_data, "updated_date", None))
                country = self._whois_as_str(getattr(whois_data, "country", None))
                dnssec = self._whois_as_str(getattr(whois_data, "dnssec", None))

                # The `whois` library only has TLD-specific field parsers
                # for a limited set of TLDs; anything else (e.g. .pk) falls
                # back to generic ICANN-style regexes that many registries'
                # plain-text WHOIS output doesn't actually use. Recover what
                # we can straight from the raw response before giving up and
                # reporting "Not Available".
                if raw_text:
                    fallback = self._whois_fallback_fields(
                        raw_text,
                        {
                            "registrar": registrar,
                            "org": org,
                            "updated_date": updated_date,
                            "country": country,
                            "dnssec": dnssec,
                        },
                    )
                    registrar = registrar or fallback.get("registrar")
                    org = org or fallback.get("org")
                    updated_date = updated_date or fallback.get("updated_date")
                    country = country or fallback.get("country")
                    dnssec = dnssec or fallback.get("dnssec")

                result.whois = WhoisInfo(
                    registrar=registrar,
                    org=org,
                    creation_date=self._whois_as_str(getattr(whois_data, "creation_date", None)),
                    expiration_date=self._whois_as_str(getattr(whois_data, "expiration_date", None)),
                    updated_date=updated_date,
                    name_servers=self._whois_as_str_list(getattr(whois_data, "name_servers", None)),
                    status=self._whois_as_str_list(getattr(whois_data, "status", None)),
                    emails=self._whois_as_str_list(getattr(whois_data, "emails", None)),
                    country=country,
                    dnssec=dnssec,
                    # Populated so a reader can still see exactly what the
                    # registry returned for any field the parser (generic
                    # or fallback) still couldn't extract - this was never
                    # set before even though WhoisInfo.raw has existed all
                    # along, so the report had no way to show it.
                    raw=raw_text,
                )
                self.logger.info("WHOIS lookup complete")

        except Exception as e:
            result.warnings.append(f"WHOIS lookup failed: {str(e)}")
            self.logger.warning(f"WHOIS failed: {e}")

    async def _probe_http(self, target: str, result: ReconResult) -> None:
        """
        Probe HTTP services on discovered ports.
        """
        # Probe every open port for HTTP. A static port->service name
        # lookup (SERVICE_SIGNATURES/COMMON_PORTS) only labels well-known
        # ports, so a real HTTP service on a non-standard port (8899,
        # 9090, ...) has no "http" in its service name and would
        # otherwise never be probed even though the port scan found it
        # open. Each probe already goes through a shared rate limiter and
        # circuit breaker below, so trying every open port is bounded and
        # safe rather than one timeout per port.
        http_ports = [port_info.port for port_info in result.open_ports]

        if not http_ports:
            # No open ports were found at all (e.g. a scan that only ran
            # against a host/port list where everything was closed) -
            # still give standard ports a direct try, since some targets
            # respond to HTTP(S) even when the TCP connect-scan missed them.
            http_ports = [80, 443]

        # Resilience: _probe_http fires http+https against every open port
        # found by the port scan, all against the same host. A single
        # shared circuit breaker (one target per call, so one breaker is
        # enough - no registry needed) stops retrying once the host has
        # failed `http_probe_circuit_failure_threshold` times in a row,
        # instead of spending the full timeout on every remaining
        # port/scheme combination against a host that's clearly down.
        circuit = CircuitBreaker(
            name=target,
            failure_threshold=self.config.scanner.http_probe_circuit_failure_threshold,
            reset_timeout=self.config.scanner.http_probe_circuit_reset_seconds,
        )
        rate_limiter = TokenBucketRateLimiter(rate=self.config.scanner.http_probe_rate_limit)

        async with httpx.AsyncClient(
            timeout=self.config.scanner.http_timeout,
            follow_redirects=False,  # redirects are followed manually within authorized scope
            verify=self.config.scanner.verify_ssl,
        ) as client:

            async def probe_url(port: int, scheme: str) -> HttpService | None:
                url = f"{scheme}://{target}:{port}" if port not in [80, 443] else f"{scheme}://{target}"
                if port == 443 and scheme == "http":
                    return None
                if port == 80 and scheme == "https":
                    return None

                try:
                    start_time = datetime.now()
                    async with rate_limiter:
                        if self.config.scanner.follow_redirects:
                            response = await circuit.call(get_scoped_redirects, client, url, self.config)
                        else:
                            response = await circuit.call(client.get, url)
                    elapsed = (datetime.now() - start_time).total_seconds() * 1000

                    # Extract title
                    title = None
                    if "text/html" in response.headers.get("content-type", ""):
                        match = re.search(r"<title>(.*?)</title>", response.text, re.IGNORECASE)
                        if match:
                            title = match.group(1).strip()

                    # redirect_url was always None: with follow_redirects off
                    # (the default), httpx never rewrites response.url, so
                    # comparing it to the request url it can never differ -
                    # every report showed "—" in the Redirect column even for
                    # the many 3xx responses in this same table. A 3xx's
                    # actual redirect target is the Location header, resolved
                    # against the request URL since it's commonly relative.
                    redirect_url = None
                    if str(response.url) != url:
                        redirect_url = str(response.url)
                    elif 300 <= response.status_code < 400:
                        location = response.headers.get("location")
                        if location:
                            redirect_url = urljoin(str(response.url), location)

                    # Untrusted web servers can send a malformed
                    # Content-Length header. Do not discard an otherwise
                    # useful HTTP service result over a bad length value.
                    try:
                        content_length = max(0, int(response.headers.get("content-length", 0)))
                    except (TypeError, ValueError):
                        content_length = None

                    # Technologies was always []: nothing in this probing
                    # pass ever ran signature matching against the response
                    # it already fetched. Reuses that same response instead
                    # of firing a second request per service. response.cookies
                    # is best-effort (not every httpx.Response-like object
                    # exposes it the same way).
                    try:
                        cookies = dict(response.cookies.items())
                    except Exception:
                        cookies = {}
                    technologies = match_technologies(
                        dict(response.headers),
                        response.text or "",
                        cookies,
                    )
                    tech_names = [f"{t.name} {t.version}".strip() if t.version else t.name for t in technologies]

                    # tls_info was always None: nothing captured the TLS
                    # handshake itself (httpx's response has no cert/cipher
                    # details), so "TLS Details" showed "Not recorded" for
                    # every HTTPS service in every report. Best-effort and
                    # bounded by the same per-probe timeout.
                    tls_info = None
                    if scheme == "https":
                        tls_info = await self._get_tls_details(
                            target, port, timeout=self.config.scanner.http_timeout
                        )

                    return HttpService(
                        url=str(response.url),
                        status_code=response.status_code,
                        title=title,
                        server=response.headers.get("server"),
                        technologies=tech_names,
                        content_length=content_length,
                        redirect_url=redirect_url,
                        response_time_ms=elapsed,
                        headers=dict(response.headers),
                        tls_info=tls_info,
                    )

                except Exception:
                    return None

            # A bounded worker pool prevents large results from creating two
            # asyncio.Tasks per open port simultaneously. Throughput is still
            # independently capped by TokenBucketRateLimiter above.
            jobs = [
                (port, scheme)
                for port in dict.fromkeys(http_ports)
                for scheme in ("http", "https")
                if not (port == 443 and scheme == "http") and not (port == 80 and scheme == "https")
            ]
            results_http: list[HttpService | None] = [None] * len(jobs)
            if jobs:
                queue: asyncio.Queue[tuple[int, int, str]] = asyncio.Queue()
                for index, (port, scheme) in enumerate(jobs):
                    queue.put_nowait((index, port, scheme))

                async def worker() -> None:
                    while True:
                        try:
                            index, port, scheme = queue.get_nowait()
                        except asyncio.QueueEmpty:
                            return
                        try:
                            results_http[index] = await probe_url(port, scheme)
                        finally:
                            queue.task_done()

                concurrency = min(len(jobs), max(1, self.config.scanner.max_concurrent_http))
                await asyncio.gather(*(worker() for _ in range(concurrency)))

            # Dedupe by final (post-redirect) URL. When a server redirects
            # http -> https, or a bare host and its explicit :443 both land
            # on the same resource, probe_url returns separate HttpService
            # objects whose `.url` is identical after following redirects.
            # Without deduping here, one real resource gets recorded (and
            # later reported) as multiple distinct findings.
            seen_urls: dict[str, HttpService] = {}
            for r in results_http:
                if not isinstance(r, HttpService):
                    continue
                key = r.url.rstrip("/").lower()
                existing = seen_urls.get(key)
                if existing is None:
                    seen_urls[key] = r
                elif r.response_time_ms is not None and (
                    existing.response_time_ms is None or r.response_time_ms < existing.response_time_ms
                ):
                    # Keep the fastest/most direct probe for a given final URL.
                    seen_urls[key] = r

            result.http_services = list(seen_urls.values())
            result.http_probed = len(http_ports)
            self.logger.info(f"Found {len(result.http_services)} HTTP services")

        # Backfill Version/Banner for the HTTP(S)-family ports _grab_banners
        # deliberately skips (see _BANNER_SKIP_SERVICES above - a plaintext
        # read against them just times out). Those ports now have exactly
        # the HTTP/TLS probe data needed to describe them instead of the
        # "—" that showed in every port-table row for cpanel/whm/webmail/
        # http(s) services: the Server header as banner/version, plus the
        # negotiated TLS protocol when the probe did an HTTPS handshake.
        self._backfill_port_banners(result)

    def _backfill_port_banners(self, result: ReconResult) -> None:
        """Fill `PortInfo.banner`/`.version` for open ports whose service
        was in `_BANNER_SKIP_SERVICES` from the HTTP/TLS probe results
        gathered for that same port, so the Open Ports table doesn't show
        an empty Version/Banner for every HTTP(S)-family service.
        """
        services_by_port: dict[int, HttpService] = {}
        for svc in result.http_services:
            try:
                port = httpx.URL(svc.url).port or (443 if svc.url.startswith("https") else 80)
            except Exception:
                continue
            existing = services_by_port.get(port)
            # Prefer a service that actually has a Server header or TLS
            # details over one that has neither (e.g. keep the https probe
            # over a plain http probe that merely redirected).
            if existing is None or (not existing.server and not existing.tls_info and (svc.server or svc.tls_info)):
                services_by_port[port] = svc

        for port_info in result.open_ports:
            svc = services_by_port.get(port_info.port)
            if svc is None:
                continue
            if not port_info.banner:
                parts = []
                if svc.server:
                    parts.append(f"Server: {svc.server}")
                parts.append(f"HTTP {svc.status_code}")
                if svc.tls_info and svc.tls_info.get("protocol"):
                    parts.append(svc.tls_info["protocol"])
                port_info.banner = " | ".join(parts)
            if not port_info.version and svc.server:
                port_info.version = svc.server
