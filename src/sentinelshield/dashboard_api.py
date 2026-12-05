from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import HTMLResponse

router = APIRouter(tags=["dashboard-api"])


@router.get("/health")
def health(request: Request) -> dict[str, Any]:
    engine = request.app.state.engine
    return {
        "status": "ok",
        "service": "sentinelshield",
        "version": "0.1.0",
        "rules_loaded": len(engine.rules),
    }


@router.get("/metrics")
def prometheus_metrics(request: Request) -> Response:
    metrics = request.app.state.metrics
    rate_limiter = request.app.state.rate_limiter
    metrics.sync_flagged_ips(rate_limiter.get_flagged_ips())
    payload, content_type = metrics.render_metrics()
    return Response(content=payload, media_type=content_type)


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request) -> HTMLResponse:
    repo = request.app.state.repository
    templates = request.app.state.templates
    stats = repo.get_stats(window_minutes=60)
    events = repo.list_events(limit=50)
    alerts = repo.list_alerts(limit=25)
    flagged_ips = repo.list_flagged_ips(include_clean=False)
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "active_page": "dashboard",
            "stats": stats,
            "events": events,
            "alerts": alerts,
            "flagged_ips": flagged_ips,
        },
    )


@router.get("/api/stats")
def api_stats(
    request: Request,
    window_minutes: int = Query(default=60, ge=0, le=10080),
) -> dict[str, Any]:
    repo = request.app.state.repository
    return repo.get_stats(window_minutes=window_minutes)


@router.get("/api/events")
def api_events(
    request: Request,
    limit: int = Query(default=100, ge=1, le=1000),
    decision: str | None = None,
    category: str | None = None,
) -> dict[str, Any]:
    repo = request.app.state.repository
    return {
        "events": repo.list_events(limit=limit, decision=decision, category=category)
    }


@router.get("/api/alerts")
def api_alerts(
    request: Request,
    limit: int = Query(default=50, ge=1, le=1000),
) -> dict[str, Any]:
    repo = request.app.state.repository
    return {"alerts": repo.list_alerts(limit=limit)}


@router.get("/api/flagged-ips")
def api_flagged_ips(
    request: Request,
    include_clean: bool = False,
) -> dict[str, Any]:
    repo = request.app.state.repository
    return {"flagged_ips": repo.list_flagged_ips(include_clean=include_clean)}


@router.get("/api/rules")
def api_rules(request: Request) -> dict[str, Any]:
    engine = request.app.state.engine
    return {"rules": [rule.model_dump(mode="json") for rule in engine.rules]}
