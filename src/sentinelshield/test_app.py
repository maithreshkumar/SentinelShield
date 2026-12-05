from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qsl

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

try:
    from python_multipart.exceptions import MultipartParseError
except ImportError:  # pragma: no cover
    MultipartParseError = ValueError  # type: ignore[assignment,misc]

router = APIRouter(tags=["test-app"])

_VIRTUAL_FILES: dict[str, str] = {
    "readme.txt": (
        "SentinelShield Educational Test Application\n"
        "Use this simulated file viewer to test safe lookups vs LFI/traversal payloads."
    ),
    "sample.txt": (
        "Sample Document\n"
        "SentinelShield inspects URL paths, query parameters, HTTP headers, and request bodies."
    ),
    "docs/week1-lab_notes.md": (
        "# Week 1 Lab Notes\n"
        "- Inspect normal HTTP traffic first to establish baseline.\n"
        "- Submit signature payloads across all 5 categories and review /dashboard."
    ),
    "notes.txt": "Lab reference notes: always verify allow vs block decisions in SQLite & JSONL.",
}

_CATALOG_ITEMS: list[dict[str, str]] = [
    {
        "id": "mod-1",
        "title": "WAF Signature Inspection",
        "summary": "Detects SQL Injection, XSS, LFI, Directory Traversal, and Command Injection.",
    },
    {
        "id": "mod-2",
        "title": "Sliding-Window Rate Limiter",
        "summary": "Tracks per-IP request volume, brute-force repeats, and automated scanning.",
    },
    {
        "id": "mod-3",
        "title": "Security Telemetry & Dashboards",
        "summary": "Streams structured events to SQLite, JSONL, Prometheus metrics, and /dashboard.",
    },
    {
        "id": "mod-4",
        "title": "Educational Test Workbench",
        "summary": "Safe simulated endpoints for search, files, ping, login, comments, and echo.",
    },
]


async def _parse_json_or_form(request: Request) -> dict[str, Any]:
    raw_body = await request.body()
    if not raw_body:
        return {}

    content_type = request.headers.get("content-type", "").lower()
    if "application/json" in content_type:
        try:
            decoded = raw_body.decode("utf-8")
            parsed = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        if not isinstance(parsed, dict):
            raise HTTPException(status_code=400, detail="JSON body must be an object")
        return parsed

    if "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
        try:
            form = await request.form()
        except HTTPException:
            raise
        except (MultipartParseError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="Invalid multipart payload") from exc
        return {str(key): str(val) for key, val in form.items()}

    text = raw_body.decode("utf-8", errors="replace")
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        if not isinstance(parsed, dict):
            raise HTTPException(status_code=400, detail="JSON body must be an object")
        return parsed

    if "=" in stripped:
        return {k: v for k, v in parse_qsl(stripped, keep_blank_values=True)}

    return {"raw": text}


def _render_workbench(request: Request, active_page: str) -> HTMLResponse:
    templates = request.app.state.templates
    settings = request.app.state.settings
    return templates.TemplateResponse(
        request=request,
        name="test_app.html",
        context={
            "active_page": active_page,
            "settings": settings,
            "virtual_files": sorted(_VIRTUAL_FILES.keys()),
        },
    )


@router.get("/", response_class=HTMLResponse, include_in_schema=False)
def root_home(request: Request) -> HTMLResponse:
    return _render_workbench(request, active_page="app")


@router.get("/app", response_class=HTMLResponse)
def test_app_workbench(request: Request) -> HTMLResponse:
    return _render_workbench(request, active_page="app")


@router.get("/app/", response_class=HTMLResponse, include_in_schema=False)
def test_app_workbench_slash(request: Request) -> HTMLResponse:
    return _render_workbench(request, active_page="app")


@router.get("/app/search")
def app_search(q: str = "") -> dict[str, Any]:
    needle = q.strip().lower()
    if not needle:
        matches = _CATALOG_ITEMS
    else:
        matches = [
            item
            for item in _CATALOG_ITEMS
            if needle in item["title"].lower() or needle in item["summary"].lower()
        ]
    return {
        "endpoint": "search",
        "query": q,
        "count": len(matches),
        "results": matches,
    }


@router.get("/app/file")
def app_file(name: str = "readme.txt") -> dict[str, Any]:
    exists = name in _VIRTUAL_FILES
    content = _VIRTUAL_FILES.get(
        name,
        f"Simulated virtual preview for '{name}' (no host filesystem access).",
    )
    return {
        "endpoint": "file",
        "filename": name,
        "exists": exists,
        "content": content,
    }


@router.get("/app/files/{filepath:path}")
def app_files(filepath: str) -> dict[str, Any]:
    exists = filepath in _VIRTUAL_FILES
    content = _VIRTUAL_FILES.get(
        filepath,
        f"Simulated virtual resource '{filepath}' (no host filesystem access).",
    )
    return {
        "endpoint": "files",
        "filepath": filepath,
        "exists": exists,
        "content": content,
    }


@router.get("/app/tools/ping")
def app_ping_get(host: str = "127.0.0.1") -> dict[str, Any]:
    target = host.strip() or "127.0.0.1"
    return {
        "endpoint": "ping",
        "host": target,
        "reachable": True,
        "latency_ms": 1.2,
        "output": f"PING {target}: 4 packets transmitted, 4 received, 0% packet loss (simulated)",
    }


@router.post("/app/tools/ping")
async def app_ping_post(request: Request, host: str = "") -> dict[str, Any]:
    payload = await _parse_json_or_form(request)
    raw_host = payload.get("host") if "host" in payload else host
    target = str(raw_host or "").strip() or "127.0.0.1"
    return {
        "endpoint": "ping",
        "host": target,
        "reachable": True,
        "latency_ms": 1.2,
        "output": f"PING {target}: 4 packets transmitted, 4 received, 0% packet loss (simulated)",
    }


@router.post("/app/login")
async def app_login(request: Request) -> dict[str, Any]:
    payload = await _parse_json_or_form(request)
    username = str(payload.get("username", ""))
    password = str(payload.get("password", ""))
    return {
        "endpoint": "login",
        "username": username,
        "authenticated": bool(username and password and password != "wrong"),
        "message": "Login attempt processed (educational endpoint)",
    }


@router.post("/app/comment")
async def app_comment(request: Request) -> dict[str, Any]:
    payload = await _parse_json_or_form(request)
    author = str(payload.get("author", "anonymous") or "anonymous")
    comment = str(payload.get("comment", ""))
    return {
        "endpoint": "comment",
        "author": author,
        "comment": comment,
        "stored": True,
        "message": "Comment received (educational endpoint)",
    }


@router.api_route(
    "/app/echo",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
)
async def app_echo(request: Request) -> dict[str, Any]:
    raw_body = await request.body()
    body_text = raw_body.decode("utf-8", errors="replace")
    return {
        "endpoint": "echo",
        "method": request.method,
        "path": request.url.path,
        "query": dict(request.query_params),
        "body": body_text,
        "content_length": len(raw_body),
    }
