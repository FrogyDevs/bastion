"""Input guards that apply to every request (found by the stress test, 2026-12-06).

PostgreSQL text and JSONB cannot hold NUL characters, so a NUL in a query
parameter or JSON body used to surface as an unhandled database error (500).
They are now refused up front with the normal error format; nothing legitimate
contains them.
"""

from __future__ import annotations

from typing import Any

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
