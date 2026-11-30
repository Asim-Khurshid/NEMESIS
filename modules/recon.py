"""
NEMESIS-CLI Recon Module
=====================
Extended reconnaissance capabilities.

`passive_recon` queries public sources only (DNS resolver + crt.sh
certificate transparency) - it never connects to the target itself.
`active_recon` remains a documented placeholder: service/version detection
is already covered by `core.scanner.ReconEngine` and `modules.techdetect`.
"""

import asyncio
import socket

import httpx

CRTSH_URL = "https://crt.sh/"


async def _resolve(domain: str) -> dict[str, list[str]]:
    """Resolve A/AAAA records via the system resolver (best-effort)."""
    loop = asyncio.get_running_loop()
    records: dict[str, list[str]] = {"A": [], "AAAA": []}
    try:
        infos = await loop.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return records
    for family, _, _, _, sockaddr in infos:
        address = sockaddr[0]
        key = "A" if family == socket.AF_INET else "AAAA" if family == socket.AF_INET6 else None
        if key and address not in records[key]:
            records[key].append(address)
    return records


async def _crtsh_certificates(domain: str, timeout: float = 15.0) -> list[dict]:
    """Certificate-transparency entries for *.domain (best-effort, never raises)."""
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(CRTSH_URL, params={"q": f"%.{domain}", "output": "json"})
        if resp.status_code != 200 or not resp.text.strip():
            return []
        data = resp.json()
    except (httpx.HTTPError, ValueError):
        return []

    seen: set[tuple[str, str]] = set()
    certificates: list[dict] = []
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict):
            continue  # External CT data may contain malformed records.
        issuer = str(entry.get("issuer_name") or "")
        for name in str(entry.get("name_value", "")).split("\n"):
            name = name.strip().lower()
            if not name or "*" in name or not (name == domain or name.endswith(f".{domain}")):
                continue
            if (name, issuer) in seen:
                continue
            seen.add((name, issuer))
            certificates.append(
                {
                    "name": name,
                    "issuer": issuer,
                    "not_before": entry.get("not_before"),
                    "not_after": entry.get("not_after"),
                }
            )
    return sorted(certificates, key=lambda c: c["name"])


async def passive_recon(target: str) -> dict:
    """
    Passive reconnaissance (no direct contact with the target).

    Includes:
    - DNS A/AAAA records (system resolver)
    - Certificate transparency logs (crt.sh)
    - Unique hostnames seen in those certificates (under "osint")
    """
    from urllib.parse import urlsplit

    raw = target.strip()
    parsed = urlsplit(raw if "://" in raw else f"//{raw}")
    domain = (parsed.hostname or "").lower().rstrip(".")
    if not domain or any(ch.isspace() for ch in domain):
        raise ValueError("target must contain a valid hostname")

    dns_records, certificates = await asyncio.gather(_resolve(domain), _crtsh_certificates(domain))

    return {
        "dns_records": dns_records,
        "certificates": certificates,
        "osint": sorted({c["name"] for c in certificates}),
    }


async def active_recon(target: str, aggressive: bool = False) -> dict:
    """
    Active reconnaissance (direct contact with target).

    Placeholder: use ``core.scanner.ReconEngine`` (ports/services) and
    ``modules.techdetect`` (fingerprinting) for real active recon.
    """
    return {
        "services": [],
        "os_guess": None,
        "banners": {},
    }
