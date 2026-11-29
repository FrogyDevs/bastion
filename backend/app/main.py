"""FastAPI application factory.

Run with: uvicorn app.main:create_app --factory
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse

from app import __version__
from app.api import enroll
from app.core.config import Settings, get_settings
from app.core.health import database_ready
from app.core.logging import RequestIdMiddleware, configure_logging


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    # root_path: set when served behind a prefix (the UI proxies /api/ -> api).
    app = FastAPI(title="Bastion API", version=__version__, root_path=settings.api_root_path)
    app.dependency_overrides[get_settings] = lambda: settings
    app.add_middleware(RequestIdMiddleware)
    app.include_router(enroll.router)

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
