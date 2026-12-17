"""FastAPI application factory.

Run with: uvicorn app.main:create_app --factory
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app import __version__
from app.api import auth, enroll, errors, incidents, proposals, servers, tenant
from app.api import settings as settings_api
from app.api.guards import reject_cross_site_writes, reject_nul_in_query
from app.api.security import (
    PeerAllowlistMiddleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
    parse_networks,
)
from app.core.config import Settings, get_settings
from app.core.health import database_ready
from app.core.logging import RequestIdMiddleware, configure_logging


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    # Docs and schema only when explicitly enabled, and never in production.
    docs = settings.api_docs and settings.app_env != "production"

    # root_path: set when served behind a prefix (the UI proxies /api/ -> api).
    app = FastAPI(title="Bastion API", version=__version__, root_path=settings.api_root_path,
                  dependencies=[Depends(reject_nul_in_query), Depends(reject_cross_site_writes)],
                  docs_url="/docs" if docs else None, redoc_url=None,
                  openapi_url="/openapi.json" if docs else None)  # fmt: skip
    app.dependency_overrides[get_settings] = lambda: settings
    errors.install(app)
    # Added last = runs first: peer allowlist (raw socket address), then client
    # address from X-Forwarded-For, rate limit, headers, request id.
    app.add_middleware(RequestIdMiddleware)
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.auth_cookie_secure)
    app.add_middleware(RateLimitMiddleware, per_minute=settings.api_rate_per_minute)
    proxies = [p.strip() for p in settings.trusted_proxies.split(",") if p.strip()]
    app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=proxies or ["127.0.0.1"])
    app.add_middleware(PeerAllowlistMiddleware,
                       networks=parse_networks(settings.api_allowed_peers))  # fmt: skip
    for module in (enroll, auth, incidents, proposals, tenant, servers, settings_api):
        app.include_router(module.router)

    @app.get("/health", tags=["ops"])
    def health() -> dict[str, str]:
        """Liveness: the process is up and serving requests."""
        return {"status": "ok", "version": __version__}

    @app.get("/ready", tags=["ops"], response_model=None)
    def ready(
        current: Annotated[Settings, Depends(get_settings)],
    ) -> dict[str, str] | JSONResponse:
        """Readiness: dependencies (the database) are reachable."""
        if database_ready(current):
            return {"status": "ready"}
        return JSONResponse(status_code=503, content={"status": "unavailable", "db": "down"})

    return app
