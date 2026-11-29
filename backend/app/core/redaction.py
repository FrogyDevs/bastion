"""Redaction of secrets before anything is logged or stored.

`redact()` walks dicts, lists and tuples and returns a redacted copy:

- Values under secret-looking keys (password, token, client_secret, ...) are
  replaced entirely.
- Strings are scanned for inline secrets: bearer tokens, JWTs,
  `key=value` / `key: value` pairs with secret-looking keys, and passwords in
  URLs (`scheme://user:pass@host`).

This is a safety net, not a licence to pass secrets around: code should still
avoid handing secrets to loggers in the first place.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

REDACTED = "[REDACTED]"

_SECRET_KEY_PARTS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "authorization",
    "api_key",
    "apikey",
    "api-key",
    "cookie",
    "credential",
    "private_key",
    "privatekey",
    "sessionid",
    "assertion",
)

_SECRET_KEY_RE = re.compile("|".join(re.escape(p) for p in _SECRET_KEY_PARTS), re.IGNORECASE)

_STRING_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Authorization: Bearer <token>
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1 " + REDACTED),
    # JWT-shaped values
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+"),
        REDACTED,
    ),
    # Credentials in URLs: scheme://user:password@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^:/@\s]+):[^@\s]+@"), r"\1:" + REDACTED + "@"),
    # key=value, key: value, "key": "value" with a secret-looking key
    (
        re.compile(
            r"""(?ix)
            (["']?[\w.-]*(?:"""
            + "|".join(re.escape(p) for p in _SECRET_KEY_PARTS)
            + r""")[\w.-]*["']?\s*[:=]\s*)
            (["']?)([^\s"',;&}]+)\2
            """
        ),
        r"\1\2" + REDACTED + r"\2",
    ),
)


def is_secret_key(key: str) -> bool:
    return bool(_SECRET_KEY_RE.search(key))


def redact_string(value: str) -> str:
    for pattern, replacement in _STRING_PATTERNS:
        value = pattern.sub(replacement, value)
    return value


def redact(value: Any) -> Any:
    """Return a redacted deep copy of `value`."""
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, Mapping):
        return {
            k: (REDACTED if isinstance(k, str) and is_secret_key(k) else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, tuple):
        return tuple(redact(v) for v in value)
    return value
