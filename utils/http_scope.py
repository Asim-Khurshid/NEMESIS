"""Conservative HTTP redirect handling for authorized assessments.

A server-controlled Location header must not expand a scan to another host,
unsafe scheme, private IP literal, or URL path outside an explicit allow-list.
The scanner records blocked 3xx responses but never requests their targets.
This is a policy boundary, NOT a defense against DNS rebinding after a host
has been resolved; network-level egress restrictions are still recommended.
"""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit

import httpx

from utils.security import validate_target

REDIRECT_CODES = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 5


def is_allowed_redirect(initial_url: str, candidate_url: str, config: object) -> bool:
    """Allow in-scope same-host HTTP(S) redirects only."""
    try:
        origin = urlsplit(initial_url)
        dest = urlsplit(candidate_url)
        if (
            dest.scheme not in ("http", "https")
            or not origin.hostname
            or not dest.hostname
            or origin.hostname.lower().rstrip(".") != dest.hostname.lower().rstrip(".")
            or dest.username is not None
            or dest.password is not None
            or (origin.scheme == "https" and dest.scheme != "https")
        ):
            return False
        security = getattr(config, "security", None)
        allow_private = bool(getattr(security, "allow_private_targets", False))
        require_auth = bool(getattr(security, "require_authorization", True))
        allowed_targets = getattr(security, "allowed_targets", []) if require_auth else None
        validate_target(candidate_url, allowed_targets=allowed_targets, allow_private=allow_private)
    except (TypeError, ValueError):
        return False
    return True


async def get_scoped_redirects(
    client: httpx.AsyncClient,
    url: str,
    config: object,
    *,
    max_redirects: int = MAX_REDIRECTS,
) -> httpx.Response:
    """Follow only approved redirects, with the HTTP client's auto-follow disabled.

    Returning a blocked redirect response allows reports to show its Location
    instead of treating a valid service as unreachable.
    """
    if max_redirects < 0:
        raise ValueError("max_redirects must be nonnegative")
    seen = {url}
    current = url
    response = await client.get(current, follow_redirects=False)
    for _ in range(max_redirects):
        if response.status_code not in REDIRECT_CODES:
            break
        location = response.headers.get("location")
        if not location:
            break
        next_url = urljoin(str(response.url), location)
        if next_url in seen or not is_allowed_redirect(url, next_url, config):
            break
        seen.add(next_url)
        current = next_url
        response = await client.get(current, follow_redirects=False)
    return response
