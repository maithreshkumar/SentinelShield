from __future__ import annotations

import json
import re
import shutil
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from prometheus_client.parser import text_string_to_metric_families

from sentinelshield.config import Settings
from sentinelshield.main import create_app
from sentinelshield.models import AlertEvent, FlaggedIPState, RuleDefinition, SecurityEvent

REPO_ROOT = Path(__file__).resolve().parent.parent

CDN_TOKENS = (
    "https://cdn.",
    "http://cdn.",
    "unpkg.com",
    "cdnjs.",
    "fonts.googleapis",
    "jsdelivr",
    "bootstrapcdn",
    "ajax.googleapis",
)


@pytest.fixture
def tmp_path(
    tmp_path_factory: pytest.TempPathFactory, request: pytest.FixtureRequest
) -> Iterator[Path]:
    try:
        yield tmp_path_factory.mktemp(request.node.name[:32])
    except PermissionError:
        fallback = Path(tempfile.mkdtemp(prefix="sentinelshield_m3_"))
        try:
            yield fallback
        finally:
            shutil.rmtree(fallback, ignore_errors=True)


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "db_path": tmp_path / "data" / "sentinelshield.db",
        "log_path": tmp_path / "logs" / "security_events.jsonl",
        "trust_proxy_headers": True,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _parse_metrics(metrics_text: str) -> dict[str, list[tuple[dict[str, str], float]]]:
    samples: dict[str, list[tuple[dict[str, str], float]]] = {}
    for family in text_string_to_metric_families(metrics_text):
        for sample in family.samples:
            samples.setdefault(sample.name, []).append((dict(sample.labels), float(sample.value)))
    return samples


# ---------------------------------------------------------------------------
# 1. Landing, Workbench UI & /app/* Endpoints (F4.1)
# ---------------------------------------------------------------------------


def test_landing_and_workbench_html_and_no_cdns(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        for path in ("/", "/app", "/app/"):
            resp = client.get(path)
            assert resp.status_code == 200
            assert "text/html" in resp.headers["content-type"]
            body_lower = resp.text.lower()
            assert "<form" in body_lower
            for target in ("/app/search", "/app/file", "/app/tools/ping", "/app/login", "/app/comment"):
                assert target in resp.text
            for token in CDN_TOKENS:
                assert token not in body_lower


def test_app_endpoints_normal_requests_and_edge_cases(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, rate_limit_max_requests=50))
    with TestClient(app) as client:
        hdrs = {"X-Forwarded-For": "198.51.100.10"}

        r_search = client.get("/app/search", params={"q": "waf"}, headers=hdrs)
        assert r_search.status_code == 200
        assert r_search.json()["endpoint"] == "search"
        assert r_search.json()["count"] >= 1

        r_search_empty = client.get("/app/search", headers=hdrs)
        assert r_search_empty.status_code == 200

        r_file = client.get("/app/file", params={"name": "readme.txt"}, headers=hdrs)
        assert r_file.status_code == 200
        assert r_file.json()["exists"] is True

        r_file_missing = client.get("/app/file", params={"name": "nonexistent_safe.txt"}, headers=hdrs)
        assert r_file_missing.status_code == 200
        assert r_file_missing.json()["exists"] is False

        r_files = client.get("/app/files/sample.txt", headers=hdrs)
        assert r_files.status_code == 200
        assert r_files.json()["filepath"] == "sample.txt"

        r_ping_get = client.get("/app/tools/ping", params={"host": "127.0.0.1"}, headers=hdrs)
        assert r_ping_get.status_code == 200
        assert r_ping_get.json()["host"] == "127.0.0.1"

        r_ping_post = client.post("/app/tools/ping", data={"host": "localhost"}, headers=hdrs)
        assert r_ping_post.status_code == 200
        assert r_ping_post.json()["host"] == "localhost"

        r_login_json = client.post(
            "/app/login",
            json={"username": "student", "password": "wrong"},
            headers=hdrs,
        )
        assert r_login_json.status_code == 200
        assert r_login_json.json()["endpoint"] == "login"

        r_login_form = client.post(
            "/app/login",
            data={"username": "student", "password": "secret"},
            headers=hdrs,
        )
        assert r_login_form.status_code == 200

        r_login_bad_json = client.post(
            "/app/login",
            content=b"{broken_json",
            headers={**hdrs, "Content-Type": "application/json"},
        )
        assert r_login_bad_json.status_code == 400

        r_comment = client.post(
            "/app/comment",
            json={"author": "alice", "comment": "Hello SentinelShield"},
            headers=hdrs,
        )
        assert r_comment.status_code == 200
        assert r_comment.json()["stored"] is True

        r_comment_bad_json = client.post(
            "/app/comment",
            content=b"{broken",
            headers={**hdrs, "Content-Type": "application/json"},
        )
        assert r_comment_bad_json.status_code == 400

        for method in ("GET", "POST", "PUT", "DELETE"):
            r_echo = client.request(method, "/app/echo", content=b"ping-body", headers=hdrs)
            assert r_echo.status_code == 200
            assert r_echo.json()["method"] == method

        r_echo_bin = client.post(
            "/app/echo",
            content=b"\xff\xfe\x00hello",
            headers={**hdrs, "Content-Type": "application/octet-stream"},
        )
        assert r_echo_bin.status_code == 200
        assert r_echo_bin.json()["content_length"] == 8


# ---------------------------------------------------------------------------
# 2. WAF Middleware Inspection, Surfaces & Prefix Scoping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path", "kwargs", "expected_cat", "expected_surface"),
    [
        ("GET", "/app/search", {"params": {"q": "' OR 1=1--"}}, "SQL_INJECTION", "query"),
        ("POST", "/app/comment", {"json": {"author": "a", "comment": "<script>alert(1)</script>"}}, "XSS", "body"),
        ("GET", "/app/file", {"params": {"name": "../../etc/passwd"}}, "LFI", "query"),
        ("GET", "/app/file", {"params": {"name": "../../../some/dir/readme.txt"}}, "DIRECTORY_TRAVERSAL", "query"),
        ("POST", "/app/tools/ping", {"data": {"host": "127.0.0.1; id"}}, "COMMAND_INJECTION", "body"),
        ("GET", "/app/search", {"params": {"q": "ok"}, "headers": {"X-Custom": "' UNION SELECT 1,2--"}}, "SQL_INJECTION", "headers"),
    ],
)
def test_waf_blocks_five_attack_categories_and_surfaces(
    tmp_path: Path,
    method: str,
    path: str,
    kwargs: dict[str, Any],
    expected_cat: str,
    expected_surface: str,
) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        headers = dict(kwargs.pop("headers", {}))
        headers["X-Test-Client-IP"] = "203.0.113.55"
        resp = client.request(method, path, headers=headers, **kwargs)
        assert resp.status_code == 403
        body = resp.json()
        assert body["decision"] == "block"
        assert body["classification"] == "malicious"
        assert body["detection_category"] == expected_cat
        assert body["matched_surface"] == expected_surface
        assert isinstance(body["matched_rules"], list) and len(body["matched_rules"]) >= 1
        assert len(body["matched_rules"]) == len(set(body["matched_rules"]))
        assert body["source_ip"] == "203.0.113.55"
        assert body["event_id"]
        assert body["message"]


@pytest.mark.anyio
async def test_raw_path_preserved_for_encoded_url_traversal(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    captured: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        captured.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/app/files/../../etc/passwd",
        "raw_path": b"/app/files/..%2f..%2fetc/passwd",
        "query_string": b"",
        "headers": [(b"x-test-client-ip", b"203.0.113.88")],
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }
    try:
        await app(scope, receive, send)
    finally:
        app.state.repository.close()

    start_msg = next(m for m in captured if m["type"] == "http.response.start")
    body_msg = next(m for m in captured if m["type"] == "http.response.body")
    assert start_msg["status"] == 403
    payload = json.loads(body_msg["body"].decode("utf-8"))
    assert payload["matched_surface"] == "url"
    assert payload["detection_category"] in ("LFI", "DIRECTORY_TRAVERSAL")


def test_protected_prefixes_and_suspicious_policy(tmp_path: Path) -> None:
    # 1. Default prefix boundary: /application/test is NOT under /app
    app_default = create_app(_make_settings(tmp_path / "d1"))
    with TestClient(app_default) as client:
        assert client.get("/application/test").status_code == 404
        # Suspicious request (.env) with default allow policy -> 404 from app, low alert, 0 violations
        r_env = client.get("/app/.env", headers={"X-Test-Client-IP": "198.51.100.40"})
        assert r_env.status_code == 404
        alerts = client.get("/api/alerts").json()["alerts"]
        assert len(alerts) == 1
        assert alerts[0]["severity"] == "low"
        assert alerts[0]["decision"] == "allow"
        assert client.get("/api/flagged-ips").json()["flagged_ips"] == []

    # 2. Custom prefix ("/custom",) leaves /app unprotected and protects /custom/*
    app_custom = create_app(_make_settings(tmp_path / "d2", protected_prefixes=("/custom",)))
    with TestClient(app_custom) as client:
        r_app = client.get("/app/search", params={"q": "' OR 1=1--"})
        assert r_app.status_code == 200
        r_custom = client.get("/custom/search", params={"q": "' OR 1=1--"})
        assert r_custom.status_code == 403

    # 3. Empty prefixes () inspects nothing
    app_empty = create_app(_make_settings(tmp_path / "d3", protected_prefixes=()))
    with TestClient(app_empty) as client:
        assert client.get("/app/search", params={"q": "' OR 1=1--"}).status_code == 200
        assert client.get("/api/events").json()["events"] == []


# ---------------------------------------------------------------------------
# 3. Rate Limiting, Brute Force, Scanning & Management Bypass
# ---------------------------------------------------------------------------


def test_distinct_get_queries_allowed_while_repeated_login_triggers_brute_force(
    tmp_path: Path,
) -> None:
    app = create_app(
        _make_settings(
            tmp_path,
            rate_limit_max_requests=20,
            brute_force_threshold=5,
            scan_threshold=8,
        )
    )
    with TestClient(app) as client:
        hdrs_search = {"X-Test-Client-IP": "198.51.100.70"}
        for i in range(6):
            r = client.get("/app/search", params={"q": f"distinct_query_{i}"}, headers=hdrs_search)
            assert r.status_code == 200

        hdrs_login = {"X-Test-Client-IP": "198.51.100.71"}
        statuses = [
            client.post(
                "/app/login",
                json={"username": "admin", "password": "wrong"},
                headers=hdrs_login,
            ).status_code
            for _ in range(5)
        ]
        assert statuses[:4] == [200, 200, 200, 200]
        assert statuses[4] == 429


def test_banned_ip_blocked_on_app_but_allowed_on_management_routes(tmp_path: Path) -> None:
    app = create_app(
        _make_settings(
            tmp_path,
            rate_limit_max_requests=2,
            perm_ban_violation_threshold=1,
            brute_force_threshold=50,
            scan_threshold=50,
        )
    )
    with TestClient(app) as client:
        hdrs = {"X-Test-Client-IP": "203.0.113.200"}
        assert client.get("/app/search", params={"q": "1"}, headers=hdrs).status_code == 200
        assert client.get("/app/search", params={"q": "2"}, headers=hdrs).status_code == 200
        r_ban = client.get("/app/search", params={"q": "3"}, headers=hdrs)
        assert r_ban.status_code == 429
        assert r_ban.json()["ip_status"] == "permanent_flagged"

        assert client.get("/app", headers=hdrs).status_code == 429
        for mgmt in ("/", "/health", "/metrics", "/dashboard", "/api/stats", "/api/events", "/api/alerts", "/api/flagged-ips", "/api/rules", "/static/js/dashboard.js"):
            assert client.get(mgmt, headers=hdrs).status_code == 200


# ---------------------------------------------------------------------------
# 4. Dashboard API, Metrics, XSS Escaping & Restart Continuity
# ---------------------------------------------------------------------------


def test_dashboard_api_metrics_and_xss_safety(tmp_path: Path) -> None:
    settings = _make_settings(
        tmp_path,
        rate_limit_max_requests=2,
        rate_limit_window_seconds=1,
        temp_ban_seconds=1,
        perm_ban_violation_threshold=3,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        # Cold start
        assert client.get("/health").json()["status"] == "ok"
        assert client.get("/dashboard").status_code == 200
        assert client.get("/static/css/style.css").status_code == 200
        assert client.get("/static/js/dashboard.js").status_code == 200
        assert client.get("/static/js/missing.js").status_code == 404

        # Trigger normal, SQLi, XSS, and rate-limit temp ban
        rl_hdrs = {"X-Test-Client-IP": "198.51.100.90"}
        client.get("/app/search", params={"q": "safe"}, headers=rl_hdrs)
        client.get("/app/search", params={"q": "safe2"}, headers=rl_hdrs)
        assert client.get("/app/search", params={"q": "safe3"}, headers=rl_hdrs).status_code == 429

        assert (
            client.get(
                "/app/search",
                params={"q": "' OR 1=1--"},
                headers={"X-Test-Client-IP": "2001:db8::42"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/app/comment",
                json={"author": "eve", "comment": "<script>window.__pwned=1</script>"},
                headers={"X-Test-Client-IP": "198.51.100.91"},
            ).status_code
            == 403
        )

        # Stats & API schema validation
        stats = client.get("/api/stats").json()
        assert stats["total_requests"] == 5
        assert stats["allowed_requests"] == 2
        assert stats["blocked_requests"] == 3
        assert stats["flagged_ips_count"] == 1

        events_resp = client.get("/api/events", params={"decision": "block"})
        assert events_resp.status_code == 200
        for ev in events_resp.json()["events"]:
            SecurityEvent.model_validate(ev)

        for al in client.get("/api/alerts").json()["alerts"]:
            AlertEvent.model_validate(al)

        for fl in client.get("/api/flagged-ips").json()["flagged_ips"]:
            FlaggedIPState.model_validate(fl)

        for rl in client.get("/api/rules").json()["rules"]:
            RuleDefinition.model_validate(rl)

        assert client.get("/api/events", params={"limit": 0}).status_code == 422
        assert client.get("/api/alerts", params={"limit": -1}).status_code == 422

        # Dashboard HTML XSS escaping & required UI keywords
        dash_html = client.get("/dashboard").text
        assert "<script>window.__pwned=1</script>" not in dash_html
        dash_lower = dash_html.lower()
        for kw in ("malicious", "blocked", "category", "trend", "flagged"):
            assert kw in dash_lower
        for token in CDN_TOKENS:
            assert token not in dash_lower

        js_text = client.get("/static/js/dashboard.js").text
        for required_js in ("fetch(", "setInterval", "/api/stats", "/api/events", "/api/alerts", "/api/flagged-ips"):
            assert required_js in js_text

        # Prometheus metrics & Grafana PromQL intersection
        samples = _parse_metrics(client.get("/metrics").text)
        live_metrics = set(samples.keys())
        live_labels = {k for lst in samples.values() for lbls, _ in lst for k in lbls}
        grafana_json = json.loads(
            (REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json").read_text(encoding="utf-8")
        )
        for panel in grafana_json["panels"]:
            for target in panel.get("targets", []):
                expr = target["expr"]
                q_metrics = set(re.findall(r"\bsentinelshield_[a-zA-Z0-9_]+\b", expr))
                assert q_metrics.issubset(live_metrics)
        assert "source_ip" in live_labels

        # Wait for temp ban expiry -> /metrics syncs gauge back to 0.0
        time.sleep(1.2)
        samples_after = _parse_metrics(client.get("/metrics").text)
        temp_val = sum(
            v
            for lbls, v in samples_after.get("sentinelshield_flagged_ips_active", [])
            if lbls.get("status") == "temporary_flagged"
        )
        assert temp_val == 0.0

    # Restart continuity: new create_app() pointing to same db_path/log_path reads persisted events
    app_restarted = create_app(settings)
    with TestClient(app_restarted) as client2:
        stats2 = client2.get("/api/stats").json()
        assert stats2["total_requests"] == 5
        assert stats2["blocked_requests"] == 3


def test_malformed_and_valid_multipart_requests_and_telemetry(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, rate_limit_max_requests=50)
    app = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        hdrs = {"X-Test-Client-IP": "198.51.100.111"}
        malformed_headers = {**hdrs, "Content-Type": "multipart/form-data; boundary=xyz"}

        for endpoint in ("/app/login", "/app/comment", "/app/tools/ping"):
            resp = client.post(endpoint, content=b"--broken", headers=malformed_headers)
            assert resp.status_code == 400
            assert resp.json()["detail"] == "Invalid multipart payload"

        missing_boundary = client.post(
            "/app/comment",
            content=b"--broken",
            headers={**hdrs, "Content-Type": "multipart/form-data"},
        )
        assert missing_boundary.status_code == 400

        valid_upload = client.post(
            "/app/comment",
            data={"author": "alice", "comment": "multipart upload ok"},
            files={"attachment": ("note.txt", b"hello", "text/plain")},
            headers=hdrs,
        )
        assert valid_upload.status_code == 200
        assert valid_upload.json()["author"] == "alice"
        assert valid_upload.json()["stored"] is True

        api_events = client.get("/api/events", params={"limit": 20}).json()["events"]
        assert len(api_events) == 5
        assert [e["status_code"] for e in api_events].count(400) == 4
        assert [e["status_code"] for e in api_events].count(200) == 1

        db_events = app.state.repository.list_events(limit=20)
        assert len(db_events) == 5

        jsonl_lines = settings.log_path.read_text(encoding="utf-8").splitlines()
        assert len(jsonl_lines) == 5
        jsonl_events = [json.loads(line) for line in jsonl_lines]
        assert {e["event_id"] for e in jsonl_events} == {e["event_id"] for e in api_events}
        assert [e["status_code"] for e in jsonl_events].count(400) == 4


def test_middleware_records_telemetry_when_downstream_route_raises(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)

    @app.get("/app/boom")
    def boom_route() -> dict[str, str]:
        raise RuntimeError("simulated downstream failure")

    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.get("/app/boom", headers={"X-Test-Client-IP": "198.51.100.123"})
        assert resp.status_code == 500

        events = client.get("/api/events", params={"limit": 10}).json()["events"]
        assert len(events) == 1
        assert events[0]["path"] == "/app/boom"
        assert events[0]["status_code"] == 500
        assert events[0]["decision"] == "allow"
        assert events[0]["source_ip"] == "198.51.100.123"

        jsonl_lines = settings.log_path.read_text(encoding="utf-8").splitlines()
        assert len(jsonl_lines) == 1
        jsonl_ev = json.loads(jsonl_lines[0])
        assert jsonl_ev["path"] == "/app/boom"
        assert jsonl_ev["status_code"] == 500

        samples = _parse_metrics(client.get("/metrics").text)
        req_count = sum(
            v
            for lbls, v in samples.get("sentinelshield_requests_total", [])
            if lbls.get("decision") == "allow"
            and lbls.get("classification") == "normal"
            and lbls.get("category") == "NONE"
            and lbls.get("surface") == "none"
        )
        assert req_count == 1.0
