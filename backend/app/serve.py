"""API entry point that fails fast on bad configuration.

Run: python -m app.serve
"""

from __future__ import annotations

import sys

import uvicorn

from app.core.config import ConfigError, load_settings


def main() -> int:
    try:
        load_settings()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    uvicorn.run(
        "app.main:create_app",
        factory=True,
        host="0.0.0.0",  # noqa: S104 - inside the container; compose limits exposure
        port=8000,
        log_config=None,
        proxy_headers=False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
