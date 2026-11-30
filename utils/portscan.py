"""
NEMESIS-CLI Fast TCP Port Scanner
=================================
Two interchangeable backends behind one interface:

* ``connect``  - pure-Python, non-blocking connect() scanner. Needs no root
  and no extra tools. Much faster than ``asyncio.open_connection`` because it
    - resolves the host ONCE (open_connection(hostname, ...) does a DNS lookup
      in a thread for every single port),
    - skips the StreamReader/StreamWriter machinery (raw non-blocking sockets),
    - sends RST on close (SO_LINGER 0) so tens of thousands of probes do not
      pile up in TIME_WAIT / exhaust ephemeral ports,
    - raises RLIMIT_NOFILE so thousands of sockets can be in flight,
    - re-probes ports that timed out once when the host mostly answers (those
      timeouts are packet loss from the burst, not filtering).
* ``naabu``    - ProjectDiscovery's naabu (same ecosystem as nuclei) when the
  binary is installed. Used automatically for large scans ("auto").

``scan_ports`` picks a backend and always falls back to ``connect``.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import socket
import struct
import sys
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from utils.logger import get_logger

logger = get_logger()

FAIL_FILTERED = "no-response (filtered/firewalled)"
FAIL_CLOSED = "closed (connection refused)"
FAIL_DNS = "DNS resolution failed"

# naabu is only worth its process start-up cost for big scans.
NAABU_MIN_PORTS = 1000


@dataclass
class PortScanOutcome:
    open_ports: list[int] = field(default_factory=list)
    failures: Counter = field(default_factory=Counter)
    backend: str = "connect"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def raise_fd_limit(wanted: int) -> int:
    """Best-effort raise of RLIMIT_NOFILE; returns the soft limit in effect."""
    if sys.platform == "win32":
        return wanted  # no RLIMIT; the Proactor loop handles many sockets
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            soft = target
        return soft
    except (ImportError, ValueError, OSError):
        return 1024


def compress_ports(ports: Iterable[int]) -> str:
    """[1,2,3,5,8,9] -> '1-3,5,8-9' (shorter command lines for naabu)."""
    ordered = sorted(set(ports))
    parts: list[str] = []
    start = prev = None
    for p in ordered:
        if start is None:
            start = prev = p
        elif p == prev + 1:
            prev = p
        else:
            parts.append(str(start) if start == prev else f"{start}-{prev}")
            start = prev = p
    if start is not None:
        parts.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(parts)


def naabu_installed() -> bool:
    return shutil.which("naabu") is not None


async def _resolve(host: str) -> tuple[int, tuple]:
    """Resolve once; return (family, sockaddr-template) preferring IPv4."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if not infos:
        raise socket.gaierror(socket.EAI_NONAME, "no address")
    infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)
    family, _, _, _, sockaddr = infos[0]
    return family, sockaddr


# ---------------------------------------------------------------------------
# backend 1: pure-Python raw connect scanner
# ---------------------------------------------------------------------------
async def _connect_pass(
    family: int,
    sockaddr: tuple,
    ports: list[int],
    concurrency: int,
    timeout: float,
    failures: Counter,
    on_progress: Callable[[int], None] | None,
    timed_out: list[int],
) -> list[int]:
    loop = asyncio.get_running_loop()
    it = iter(ports)
    open_ports: list[int] = []
    linger = struct.pack("ii", 1, 0)
    ip = sockaddr[0]
    extra = sockaddr[2:]  # (flowinfo, scope_id) for IPv6

    async def probe(port: int) -> None:
        sock = None
        connected = False
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.setblocking(False)
            addr = (ip, port, *extra)
            await asyncio.wait_for(loop.sock_connect(sock, addr), timeout=timeout)
            connected = True
            open_ports.append(port)
        except TimeoutError:
            failures[FAIL_FILTERED] += 1
            timed_out.append(port)
        except ConnectionRefusedError:
            failures[FAIL_CLOSED] += 1
        except OSError as exc:
            failures[f"network error: {exc.__class__.__name__}"] += 1
        finally:
            if sock is not None:
                if connected:
                    try:
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
                    except OSError:
                        pass
                sock.close()

    async def worker() -> None:
        batch = 0
        for port in it:
            await probe(port)
            batch += 1
            if on_progress and batch >= 128:
                on_progress(batch)
                batch = 0
        if on_progress and batch:
            on_progress(batch)

    await asyncio.gather(*(worker() for _ in range(max(1, min(concurrency, len(ports))))))
    return open_ports


async def connect_scan(
    host: str,
    ports: list[int],
    *,
    concurrency: int = 2000,
    timeout: float = 1.0,
    on_progress: Callable[[int], None] | None = None,
) -> PortScanOutcome:
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")
    if concurrency < 1:
        raise ValueError("concurrency must be at least one")
    if any(not isinstance(p, int) or isinstance(p, bool) or not 1 <= p <= 65535 for p in ports):
        raise ValueError("ports must be integers from 1 to 65535")
    outcome = PortScanOutcome(backend="connect")
    if not ports:
        return outcome

    try:
        family, sockaddr = await _resolve(host)
    except (socket.gaierror, OSError):
        outcome.failures[FAIL_DNS] += len(ports)
        if on_progress:
            on_progress(len(ports))
        return outcome

    limit = raise_fd_limit(concurrency + 256)
    concurrency = max(1, min(concurrency, limit - 128))

    timed_out: list[int] = []
    outcome.open_ports = await _connect_pass(
        family, sockaddr, ports, concurrency, timeout, outcome.failures, on_progress, timed_out
    )

    # A host that mostly answers (open/RST) but timed out on a few ports was
    # most likely dropping packets under the burst - give those one slower
    # retry. A host that drops everything is genuinely filtered: skip.
    if timed_out and len(timed_out) <= max(8, len(ports) // 4):
        retry_failures: Counter = Counter()
        again: list[int] = []
        found = await _connect_pass(
            family, sockaddr, sorted(timed_out), max(1, concurrency // 4), timeout * 2, retry_failures, None, again
        )
        if found:
            outcome.open_ports.extend(found)
            outcome.failures[FAIL_FILTERED] -= len(found)
    outcome.open_ports = sorted(set(outcome.open_ports))
    return outcome


# ---------------------------------------------------------------------------
# backend 2: naabu (optional)
# ---------------------------------------------------------------------------
async def naabu_scan(
    host: str,
    ports: list[int],
    *,
    rate: int = 7000,
    concurrency: int = 100,
    timeout: float = 1.0,
    max_runtime: int = 900,
) -> PortScanOutcome | None:
    """Run naabu (connect scan, no root needed). Returns None on any failure."""
    cmd = [
        "naabu",
        "-host", host,
        "-p", compress_ports(ports),
        "-rate", str(rate),
        "-c", str(concurrency),
        "-timeout", str(int(timeout * 1000)),
        "-retries", "1",
        "-scan-type", "c",
        "-Pn",
        "-json",
        "-silent",
        "-no-color",
        "-disable-update-check",
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=max_runtime)
        except asyncio.CancelledError:
            if proc.returncode is None:
                proc.kill()
            await asyncio.shield(proc.communicate())
            raise
        except TimeoutError:
            if proc.returncode is None:
                proc.kill()
            await proc.communicate()
            logger.warning("naabu timed out after %ss; falling back to built-in scanner", max_runtime)
            return None
    except (OSError, FileNotFoundError) as exc:
        logger.warning("naabu could not start (%s); falling back to built-in scanner", exc)
        return None

    if proc.returncode:
        logger.warning(
            "naabu exited %s (%s); falling back to built-in scanner",
            proc.returncode,
            stderr.decode(errors="replace").strip()[:200],
        )
        return None

    allowed = set(ports)
    found: set[int] = set()
    for line in stdout.decode(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            port = int(json.loads(line).get("port"))
        except (ValueError, TypeError, AttributeError):
            continue
        if port in allowed:
            found.add(port)
    outcome = PortScanOutcome(open_ports=sorted(found), backend="naabu")
    return outcome


# ---------------------------------------------------------------------------
# public entry point
# ---------------------------------------------------------------------------
async def scan_ports(
    host: str,
    ports: list[int],
    *,
    backend: str = "auto",
    concurrency: int = 2000,
    timeout: float = 1.0,
    rate: int = 7000,
    on_progress: Callable[[int], None] | None = None,
) -> PortScanOutcome:
    """Scan `ports` on `host` with the fastest available backend."""
    backend = (backend or "auto").lower()
    use_naabu = backend == "naabu" or (backend == "auto" and len(ports) >= NAABU_MIN_PORTS)
    if use_naabu and naabu_installed():
        outcome = await naabu_scan(host, ports, rate=rate, timeout=max(timeout, 0.5))
        if outcome is not None:
            if on_progress:
                on_progress(len(ports))
            return outcome
    elif backend == "naabu":
        logger.warning("port_backend=naabu but naabu is not installed; using built-in scanner")
    return await connect_scan(host, ports, concurrency=concurrency, timeout=timeout, on_progress=on_progress)
