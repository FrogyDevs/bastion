"""Input guards that apply to every request (found by the stress test, 2026-12-06).

PostgreSQL text and JSONB cannot hold NUL characters, so a NUL in a query
parameter or JSON body used to surface as an unhandled database error (500).
They are now refused up front with the normal error format; nothing legitimate
contains them.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from fastapi import Request

from app.api.errors import ApiError

NUL = "\x00"


def contains_nul(value: Any, depth: int = 0) -> bool:
    if depth > 64:  # bodies are size-capped; this only bounds recursion
        return False
    if isinstance(value, str):
        return NUL in value
    if isinstance(value, dict):
        return any(contains_nul(k, depth + 1) or contains_nul(v, depth + 1)
                   for k, v in value.items())  # fmt: skip
    if isinstance(value, (list, tuple)):
        return any(contains_nul(v, depth + 1) for v in value)
    return False


def reject_nul_in_query(request: Request) -> None:
    """Global dependency: no NUL in any query parameter name or value."""
    if any(NUL in k or NUL in v for k, v in request.query_params.multi_items()):
        raise ApiError(422, "the request contains a NUL character")


SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _hostname(value: str) -> str | None:
    try:
        return urlsplit(value if "//" in value else f"//{value}").hostname
    except ValueError:
        return None


def reject_cross_site_writes(request: Request) -> None:
    """Global dependency: a browser write must come from the UI's own site.

    Defense in depth next to the CSRF token and the SameSite=Strict cookie, and
    the only cross-site guard on /auth/login, which has no session yet. Browsers
    send `Sec-Fetch-Site` and `Origin` on writes; a request with neither is not
    from a browser and is left to the other checks. Hostnames are compared
    without the port, because the UI's nginx forwards `$host`, which drops it.
    """
    if request.method in SAFE_METHODS:
        return
    if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
        raise ApiError(403, "cross-site request refused", code="cross_origin")
    origin = request.headers.get("origin")
    if origin is None:
        return
    own = _hostname(request.headers.get("host", ""))
    if origin == "null" or own is None or _hostname(origin) != own:
        raise ApiError(403, "cross-site request refused", code="cross_origin")
