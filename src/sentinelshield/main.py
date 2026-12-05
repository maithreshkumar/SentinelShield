from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from sentinelshield import __version__
from sentinelshield.config import Settings, get_settings
from sentinelshield.dashboard_api import router as dashboard_router
from sentinelshield.metrics import MetricsRegistry
from sentinelshield.middleware import SentinelShieldMiddleware
from sentinelshield.rate_limiter import RateLimiter
from sentinelshield.rules.engine import InspectionEngine
from sentinelshield.storage import SecurityRepository
from sentinelshield.test_app import router as test_app_router

_PACKAGE_DIR = Path(__file__).resolve().parent


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure a self-contained SentinelShield FastAPI application."""
    cfg = settings if settings is not None else get_settings()

    engine = InspectionEngine(cfg.rules_path, suspicious_action=cfg.suspicious_action)
    rate_limiter = RateLimiter(cfg)
    repository = SecurityRepository(cfg.db_path, cfg.log_path)
    metrics = MetricsRegistry()
    templates = Jinja2Templates(directory=str(_PACKAGE_DIR / "templates"))

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            repository.close()

    app_instance = FastAPI(
        title="SentinelShield WAF & IDS",
        version=__version__,
        description=(
            "Educational Intrusion Detection and Web Protection System with "
            "a local test application, real-time dashboard, and Prometheus telemetry."
        ),
        lifespan=lifespan,
    )

    app_instance.state.settings = cfg
    app_instance.state.engine = engine
    app_instance.state.rate_limiter = rate_limiter
    app_instance.state.repository = repository
    app_instance.state.repo = repository
    app_instance.state.metrics = metrics
    app_instance.state.templates = templates

    app_instance.mount(
        "/static",
        StaticFiles(directory=str(_PACKAGE_DIR / "static")),
        name="static",
    )

    app_instance.include_router(test_app_router)
    app_instance.include_router(dashboard_router)

    app_instance.add_middleware(
        SentinelShieldMiddleware,
        settings=cfg,
        engine=engine,
        rate_limiter=rate_limiter,
        repository=repository,
        metrics=metrics,
    )

    return app_instance


app = create_app()
