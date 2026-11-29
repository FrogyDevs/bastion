"""Shared types and helpers for log-source parsers.

Parsers turn one untrusted `SyslogMessage` into typed fields. Rules:
- never raise on odd input: return None (-> "unknown") instead;
- only anchored, bounded regexes or plain string scanning (no ReDoS);
- cap every string value (`cap`) so a hostile line can't bloat storage.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

ParseStatus = Literal["parsed", "unknown", "error"]
FieldValue = str | int | bool | list[str] | None

MAX_VALUE = 1024
MAX_LIST = 64


@dataclass(frozen=True)
class ParseResult:
    status: ParseStatus
    parser: str | None
    action: str | None = None
    fields: dict[str, FieldValue] = field(default_factory=dict)


def parsed(parser: str, action: str, **fields: FieldValue) -> ParseResult:
    return ParseResult("parsed", parser, action, {k: v for k, v in fields.items() if v is not None})


def cap(value: str | None, limit: int = MAX_VALUE) -> str | None:
    if value is None:
        return None
    return value[:limit]


def to_int(value: str | None) -> int | None:
    if value is None or not value.isdigit() or len(value) > 18:
        return None
    return int(value)


def kv_pairs(text: str, *, max_pairs: int = 128) -> tuple[dict[str, str], list[str]]:
    """Split `k=v k2="v 2" k3='x' FLAG` into ({k: v}, [FLAG]). Linear, never raises."""
    pairs: dict[str, str] = {}
    flags: list[str] = []
    i, n = 0, len(text)
    while i < n and len(pairs) + len(flags) < max_pairs:
        while i < n and text[i] == " ":
            i += 1
        if i >= n:
            break
        start = i
        while i < n and text[i] not in " =":
            i += 1
        key = text[start:i]
        if i >= n or text[i] == " ":
            if key:
                flags.append(key[:64])
            continue
        i += 1  # '='
        if i < n and text[i] in "\"'":
            quote = text[i]
            end = text.find(quote, i + 1)
            if end == -1:
                end = n
            value = text[i + 1 : end]
            i = end + 1
        else:
            end = text.find(" ", i)
            if end == -1:
                end = n
            value = text[i:end]
            i = end
        if key and key not in pairs:
            pairs[key[:64]] = value[:MAX_VALUE]
    return pairs, flags


def split_user_ip_port(text: str) -> tuple[str | None, str | None, int | None]:
    """Parse `[invalid user|authenticating user|user] NAME IP port N ...`."""
    rest = text
    user: str | None = None
    for prefix in ("invalid user ", "authenticating user ", "user "):
        if rest.startswith(prefix):
            rest = rest[len(prefix) :]
            name, _, rest = rest.partition(" ")
            user = name
            break
    ip, _, rest = rest.partition(" ")
    if not rest.startswith("port "):
        return user, None, None
    port_str = rest[5:].split(" ", 1)[0].split(":", 1)[0]
    return user, ip or None, to_int(port_str)
