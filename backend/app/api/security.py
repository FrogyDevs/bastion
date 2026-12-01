"""Security headers and a per-address request limit for the API (WP-21).

There is no CORS: the UI is served from the same origin (nginx proxies /api/),
so browsers block cross-origin reads by default. Writes additionally need the
session's CSRF token (see deps.py) and the session cookie is SameSite=Strict.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api.errors import error_response

DOCS_PATHS = ("/docs", "/openapi.json", "/redoc")
UNLIMITED = ("/health", "/ready")
log = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_networks(spec: str) -> list[Network]:
    """'10.0.0.0/8, 127.0.0.1' -> networks; a bare address is a single host."""
    out: list[Network] = []
    for part in (p.strip() for p in spec.split(",")):
        if not part:
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            raise ValueError(f"{part!r} is not a network") from None
    return out


class PeerAllowlistMiddleware:
    """Refuse every connection whose TCP peer is not in the allowlist.

    It must be the outermost middleware: it reads the socket's peer address
    before ProxyHeadersMiddleware replaces it with X-Forwarded-For, so a direct
    caller cannot claim to be the proxy. In the compose stack the only allowed
    peers are the UI's nginx (fixed address) and loopback (health checks).
    """

    def __init__(self, app: ASGIApp, *, networks: list[Network]) -> None:
        self.app = app
        self.networks = networks

    def _allowed(self, host: str) -> bool:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(ip in n for n in self.networks if n.version == ip.version)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket") or not self.networks:
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        host = client[0] if client else ""
        if not self._allowed(host):
            # Address only: the request itself is untrusted and not logged.
            log.warning("api.peer_refused", extra={"peer": host[:64]})
            response = error_response(403, "not allowed")
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, *, hsts: bool) -> None:
        self.app = app
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        docs = str(scope.get("path", "")).startswith(DOCS_PATHS)

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                extra = {
                    b"x-content-type-options": b"nosniff",
                    b"x-frame-options": b"DENY",
                    b"referrer-policy": b"no-referrer",
                    b"cache-control": b"no-store",
                    b"cross-origin-resource-policy": b"same-origin",
                }
                if not docs:  # the dev-only Swagger page needs scripts from its CDN
                    extra[b"content-security-policy"] = (
                        b"default-src 'none'; frame-ancestors 'none'"
                    )
                if self.hsts:
                    extra[b"strict-transport-security"] = b"max-age=31536000"
                present = {k.lower() for k, _ in headers}
                headers += [(k, v) for k, v in extra.items() if k not in present]
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)


class RateLimitMiddleware:
    """Fixed one-minute window per client address, in memory (one api process)."""

    def __init__(self, app: ASGIApp, *, per_minute: int) -> None:
        self.app = app
        self.per_minute = per_minute
        self._counts: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()

    def _allow(self, ip: str) -> bool:
        window = int(time.monotonic() // 60)
        with self._lock:
            if len(self._counts) > 50_000:  # forget old windows; bounded memory
                self._counts = {k: v for k, v in self._counts.items() if v[0] == window}
            start, n = self._counts.get(ip, (window, 0))
            if start != window:
                start, n = window, 0
            self._counts[ip] = (start, n + 1)
            return n < self.per_minute

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or str(scope.get("path", "")).endswith(UNLIMITED):
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        ip = client[0] if client else "unknown"
        if not self._allow(ip):
            response = error_response(429, "too many requests, slow down")
            response.headers["retry-after"] = "60"
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)
