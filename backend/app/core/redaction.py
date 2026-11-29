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
    (
        re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,30}://[^:/@\s]{1,256}):[^@\s]{1,256}@"),
        r"\1:" + REDACTED + "@",
    ),
)

# key=value, key: value, "key": "value". The key must start at a token
# boundary (lookbehind), so each position is tried at most once; whether the
# key is secret-looking is decided in Python, not by regex alternation.
_KEY_VALUE_RE = re.compile(
    r"""(?x)
    (?<![\w.-])
    (?P<prefix>(?P<q1>["']?)(?P<key>[\w.-]{1,80})(?P=q1)\s{0,5}[:=]\s{0,5})
    (?P<q2>["']?)(?P<value>[^\s"',;&}]+)(?P=q2)
    """
)
# Every repetition above that can start at any position is bounded. Log content
# is attacker-controlled, so unbounded backtracking here would be a ReDoS.
# tests/test_redaction.py::test_redaction_is_linear_on_adversarial_input guards this.


def _redact_key_value(match: re.Match[str]) -> str:
    if not is_secret_key(match["key"]):
        return match[0]
    return f"{match['prefix']}{match['q2']}{REDACTED}{match['q2']}"


# Exact-case names that contain a secret-looking part but are not secrets:
# the working-directory variables sudo logs as `PWD=/home/alice`.
_NOT_SECRET_KEYS = frozenset({"PWD", "OLDPWD"})


def is_secret_key(key: str) -> bool:
    if key in _NOT_SECRET_KEYS:
        return False
    return bool(_SECRET_KEY_RE.search(key))


def redact_string(value: str) -> str:
    for pattern, replacement in _STRING_PATTERNS:
        value = pattern.sub(replacement, value)
    return _KEY_VALUE_RE.sub(_redact_key_value, value)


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
