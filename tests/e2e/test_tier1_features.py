"""Tier 1 Opaque-Box E2E Tests: Core Feature Behavior (109 tests across 19 features)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from . import conftest as h


class _LinkAndFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict[str, str]] = []
        self.scripts: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "form":
            self.forms.append(attr_map)
        elif tag.lower() == "script" and "src" in attr_map:
            self.scripts.append(attr_map["src"])
        elif tag.lower() == "link" and "href" in attr_map:
            self.links.append(attr_map["href"])


# =============================================================================
# F0.1 — Configuration & Policy Schema (6 tests)
# =============================================================================


def test_t1_f0_1_01_default_settings_contract() -> None:
    """T1-F0.1-01: Default Settings() values match PROJECT.md §1 contract."""
    settings_cls = h.import_sut_attr("sentinelshield.config", "Settings")
    s = settings_cls()
    assert s.host == "127.0.0.1"
    assert s.port == 8000
    assert Path(s.db_path) == Path("data/sentinelshield.db")
    assert Path(s.log_path) == Path("logs/security_events.jsonl")
    assert Path(s.rules_path).name == "signatures.yaml"
    assert Path(s.rules_path).exists()
    assert s.rate_limit_window_seconds == 60
    assert s.rate_limit_max_requests == 20
    assert s.brute_force_threshold == 5
    assert s.scan_threshold == 8
    assert s.temp_ban_seconds == 120
    assert s.perm_ban_violation_threshold == 3
    assert s.trust_proxy_headers is True
    assert s.suspicious_action == "allow"
    assert tuple(s.protected_prefixes) == ("/app",)


def test_t1_f0_1_02_env_var_loading_via_get_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """T1-F0.1-02: get_settings() reads SENTINELSHIELD_* environment overrides."""
    get_settings = h.import_sut_attr("sentinelshield.config", "get_settings")
    if hasattr(get_settings, "cache_clear"):
        get_settings.cache_clear()

    db_file = tmp_path / "env_db" / "custom.db"
    log_file = tmp_path / "env_logs" / "custom.jsonl"
    monkeypatch.setenv("SENTINELSHIELD_PORT", "9095")
    monkeypatch.setenv("SENTINELSHIELD_RATE_LIMIT_MAX_REQUESTS", "7")
    monkeypatch.setenv("SENTINELSHIELD_TEMP_BAN_SECONDS", "30")
    monkeypatch.setenv("SENTINELSHIELD_TRUST_PROXY_HEADERS", "false")
    monkeypatch.setenv("SENTINELSHIELD_SUSPICIOUS_ACTION", "block")
    monkeypatch.setenv("SENTINELSHIELD_DB_PATH", str(db_file))
    monkeypatch.setenv("SENTINELSHIELD_LOG_PATH", str(log_file))

    try:
        s = get_settings()
        assert s.port == 9095
        assert s.rate_limit_max_requests == 7
        assert s.temp_ban_seconds == 30
        assert s.trust_proxy_headers is False
        assert s.suspicious_action == "block"
        assert Path(s.db_path) == db_file
        assert Path(s.log_path) == log_file
    finally:
        if hasattr(get_settings, "cache_clear"):
            get_settings.cache_clear()


def test_t1_f0_1_03_protected_prefixes_scope_control(make_client: Any) -> None:
    """T1-F0.1-03: protected_prefixes determines which routes are WAF-inspected."""
    bundle = make_client(protected_prefixes=("/custom",))
    hdrs = bundle.xff_headers()

    r_app = bundle.client.get("/app/search", params={"q": "' OR 1=1--"}, headers=hdrs)
    assert r_app.status_code != 403
    assert r_app.status_code == 200

    r_custom = bundle.client.get("/custom/search", params={"q": "' OR 1=1--"}, headers=hdrs)
    assert r_custom.status_code == 403
    body = r_custom.json()
    assert body["decision"] == "block"
    assert body["detection_category"] == "SQL_INJECTION"


def test_t1_f0_1_04_suspicious_action_allow_vs_block(
    make_client: Any, make_suspicious_rules_file: Any
) -> None:
    """T1-F0.1-04: suspicious_action='allow' permits + logs/alerts; 'block' returns 403."""
    rules_path, token = make_suspicious_rules_file(include_default_rules=True)

    b_allow = make_client(rules_path=rules_path, suspicious_action="allow")
    r_allow = b_allow.client.get(
        "/app/search", params={"q": token}, headers=b_allow.xff_headers()
    )
    assert r_allow.status_code == 200
    events_allow = b_allow.client.get("/api/events").json()["events"]
    assert any(
        e["classification"] == "suspicious" and e["decision"] == "allow"
        for e in events_allow
    )
    assert len(b_allow.client.get("/api/alerts").json()["alerts"]) >= 1

    b_block = make_client(rules_path=rules_path, suspicious_action="block")
    r_block = b_block.client.get(
        "/app/search", params={"q": token}, headers=b_block.xff_headers()
    )
    assert r_block.status_code == 403
    body = r_block.json()
    assert body["decision"] == "block"
    assert body["classification"] == "suspicious"


def test_t1_f0_1_05_custom_rules_path_override(
    make_client: Any, default_settings: Any, tmp_path: Path
) -> None:
    """T1-F0.1-05: Custom rules_path YAML replaces the active rule catalog."""
    custom_rules = [
        {
            "rule_id": "CUSTOM-SQL-1",
            "name": "Custom SQL Token",
            "category": "SQL_INJECTION",
            "severity": "malicious",
            "targets": ["query", "body"],
            "pattern": "CUSTOM_EVIL_TOKEN",
            "default_action": "block",
            "description": "Custom E2E rule.",
        }
    ]
    custom_path = h.write_rules_yaml(
        tmp_path / "custom_rules.yaml",
        custom_rules,
        template_rules_path=Path(default_settings.rules_path),
    )
    bundle = make_client(rules_path=custom_path)

    rules_resp = bundle.client.get("/api/rules")
    assert rules_resp.status_code == 200
    rule_ids = [r["rule_id"] for r in rules_resp.json()["rules"]]
    assert rule_ids == ["CUSTOM-SQL-1"]

    r_hit = bundle.client.get(
        "/app/search", params={"q": "CUSTOM_EVIL_TOKEN"}, headers=bundle.xff_headers()
    )
    assert r_hit.status_code == 403

    r_miss = bundle.client.get(
        "/app/search", params={"q": "' OR 1=1--"}, headers=bundle.xff_headers()
    )
    assert r_miss.status_code == 200


def test_t1_f0_1_06_isolated_db_and_log_path_creation(
    make_client: Any, tmp_path: Path
) -> None:
    """T1-F0.1-06: Nested non-existent db_path and log_path parents are auto-created."""
    db_path = tmp_path / "nested" / "db" / "sentinel.db"
    log_path = tmp_path / "nested" / "logs" / "events.jsonl"
    bundle = make_client(db_path=db_path, log_path=log_path)

    resp = bundle.client.get("/app/search", params={"q": "hello"}, headers=bundle.xff_headers())
    assert resp.status_code == 200
    assert db_path.exists()
    assert log_path.exists()
    assert len(h.read_jsonl_events(log_path)) == 1
    assert len(h.query_sqlite_events(db_path)) == 1


# =============================================================================
# F0.2 — Canonical Event, Alert & Rule Models (6 tests)
# =============================================================================


def test_t1_f0_2_01_enum_members_exact_contract() -> None:
    """T1-F0.2-01: Model enums expose the exact canonical values in PROJECT.md §2."""
    dc = h.import_sut_attr("sentinelshield.models", "DetectionCategory")
    cl = h.import_sut_attr("sentinelshield.models", "Classification")
    dec = h.import_sut_attr("sentinelshield.models", "Decision")
    surf = h.import_sut_attr("sentinelshield.models", "InspectionSurface")
    flag = h.import_sut_attr("sentinelshield.models", "IPFlagStatus")

    assert {m.value for m in dc} == {
        "SQL_INJECTION",
        "XSS",
        "LFI",
        "DIRECTORY_TRAVERSAL",
        "COMMAND_INJECTION",
        "RATE_LIMIT",
        "BRUTE_FORCE",
        "AUTOMATED_SCANNING",
        "NONE",
    }
    assert {m.value for m in cl} == {"normal", "suspicious", "malicious"}
    assert {m.value for m in dec} == {"allow", "block"}
    assert {m.value for m in surf} == {
        "url",
        "query",
        "headers",
        "body",
        "rate_limiter",
        "none",
    }
    assert {m.value for m in flag} == {
        "clean",
        "temporary_flagged",
        "permanent_flagged",
    }


def test_t1_f0_2_02_api_rules_matches_rule_definition_schema(e2e_client: Any) -> None:
    """T1-F0.2-02: GET /api/rules matches RuleDefinition contract."""
    resp = e2e_client.client.get("/api/rules")
    assert resp.status_code == 200
    rules = resp.json()["rules"]
    assert isinstance(rules, list) and len(rules) > 0

    valid_cats = {
        "SQL_INJECTION",
        "XSS",
        "LFI",
        "DIRECTORY_TRAVERSAL",
        "COMMAND_INJECTION",
    }
    for r in rules:
        for field in (
            "rule_id",
            "name",
            "category",
            "severity",
            "targets",
            "pattern",
            "default_action",
            "description",
        ):
            assert field in r
        assert r["category"] in valid_cats
        assert r["severity"] in ("suspicious", "malicious")
        assert set(r["targets"]).issubset({"url", "query", "headers", "body"})
        assert r["default_action"] in ("allow", "block")


def test_t1_f0_2_03_events_and_jsonl_match_security_event_schema(
    e2e_client: Any,
) -> None:
    """T1-F0.2-03: /api/events and JSONL records conform to SecurityEvent schema."""
    hdrs = e2e_client.xff_headers()
    assert e2e_client.client.get("/app/search", params={"q": "books"}, headers=hdrs).status_code == 200
    assert (
        e2e_client.client.get("/app/search", params={"q": "' OR 1=1--"}, headers=hdrs).status_code
        == 403
    )

    api_events = e2e_client.client.get("/api/events").json()["events"]
    jsonl_events = h.read_jsonl_events(Path(e2e_client.settings.log_path))
    assert len(api_events) == 2
    assert len(jsonl_events) == 2

    required_fields = {
        "event_id",
        "timestamp",
        "source_ip",
        "method",
        "path",
        "query_string",
        "classification",
        "detection_category",
        "matched_categories",
        "matched_rules",
        "matched_surface",
        "decision",
        "status_code",
        "evidence",
        "ip_status",
        "alert_id",
    }
    for container in (api_events, jsonl_events):
        for ev in container:
            assert required_fields.issubset(ev.keys())
            h.parse_utc_iso8601(ev["timestamp"])
            assert ev["source_ip"] == e2e_client.client_ip


def test_t1_f0_2_04_api_alerts_matches_alert_event_schema(e2e_client: Any) -> None:
    """T1-F0.2-04: /api/alerts entries match AlertEvent schema and link to event_id."""
    r = e2e_client.client.get(
        "/app/search",
        params={"q": "' UNION SELECT 1,2--"},
        headers=e2e_client.xff_headers(),
    )
    assert r.status_code == 403
    block_event_id = r.json()["event_id"]

    alerts_resp = e2e_client.client.get("/api/alerts")
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()["alerts"]
    assert len(alerts) >= 1
    alert = alerts[0]
    for field in (
        "alert_id",
        "timestamp",
        "source_ip",
        "severity",
        "category",
        "decision",
        "message",
        "event_id",
    ):
        assert field in alert
    h.parse_utc_iso8601(alert["timestamp"])
    assert alert["severity"] in ("low", "medium", "high", "critical")
    assert alert["category"] == "SQL_INJECTION"
    assert alert["decision"] == "block"
    assert alert["message"]
    assert alert["event_id"] == block_event_id


def test_t1_f0_2_05_api_flagged_ips_matches_state_schema(make_client: Any) -> None:
    """T1-F0.2-05: /api/flagged-ips entries conform to FlaggedIPState schema."""
    bundle = make_client(rate_limit_max_requests=2, rate_limit_window_seconds=60)
    hdrs = bundle.xff_headers()
    assert bundle.client.get("/app/search", params={"q": "a"}, headers=hdrs).status_code == 200
    assert bundle.client.get("/app/search", params={"q": "b"}, headers=hdrs).status_code == 200
    assert bundle.client.get("/app/search", params={"q": "c"}, headers=hdrs).status_code == 429

    resp = bundle.client.get("/api/flagged-ips")
    assert resp.status_code == 200
    flagged = resp.json()["flagged_ips"]
    matching = [f for f in flagged if f["source_ip"] == bundle.client_ip]
    assert len(matching) == 1
    entry = matching[0]
    for field in (
        "source_ip",
        "status",
        "violation_count",
        "total_requests",
        "reasons",
        "first_seen",
        "last_seen",
        "expires_at",
    ):
        assert field in entry
    assert entry["status"] in ("temporary_flagged", "permanent_flagged")
    assert entry["violation_count"] >= 1
    assert entry["total_requests"] >= 3
    assert len(entry["reasons"]) >= 1
    h.parse_utc_iso8601(entry["first_seen"])
    h.parse_utc_iso8601(entry["last_seen"])
    if entry["status"] == "temporary_flagged":
        assert entry["expires_at"] is not None


def test_t1_f0_2_06_block_http_response_payload_contract(e2e_client: Any) -> None:
    """T1-F0.2-06: Block response JSON contains all contracted fields."""
    r = e2e_client.client.get(
        "/app/search",
        params={"q": "<script>alert(1)</script>"},
        headers=e2e_client.xff_headers(),
    )
    assert r.status_code == 403
    payload = r.json()
    assert payload["decision"] == "block"
    assert payload["classification"] == "malicious"
    assert payload["detection_category"] == "XSS"
    assert isinstance(payload["matched_rules"], list) and len(payload["matched_rules"]) >= 1
    assert payload["matched_surface"] == "query"
    assert payload["ip_status"] in ("clean", "temporary_flagged", "permanent_flagged")
    assert payload["event_id"]
    assert payload["source_ip"] == e2e_client.client_ip
    assert payload["message"]


# =============================================================================
# F1.1 — HTTP Request Extraction & Normalization (6 tests)
# =============================================================================


def test_t1_f1_1_01_url_path_extraction_and_inspection(e2e_server: Any) -> None:
    """T1-F1.1-01: Raw URL path traversal is extracted and blocked on surface='url'."""
    status, _, raw_body = e2e_server.raw_request(
        "GET",
        "/app/files/..%2f..%2fetc/passwd",
        headers={"X-Forwarded-For": e2e_server.client_ip},
    )
    assert status == 403
    data = json.loads(raw_body.decode("utf-8"))
    assert data["matched_surface"] == "url"
    assert data["detection_category"] in ("LFI", "DIRECTORY_TRAVERSAL")


def test_t1_f1_1_02_query_param_extraction_and_plus_decoding(e2e_client: Any) -> None:
    """T1-F1.1-02: Query parameter '+' and '%27' decoding reveals SQLi."""
    r = e2e_client.client.get(
        "/app/search?q=admin%27+OR+1%3D1--",
        headers=e2e_client.xff_headers(),
    )
    assert r.status_code == 403
    data = r.json()
    assert data["detection_category"] == "SQL_INJECTION"
    assert data["matched_surface"] == "query"


def test_t1_f1_1_03_http_header_extraction_and_inspection(e2e_client: Any) -> None:
    """T1-F1.1-03: Malicious payload in custom HTTP header is detected on surface='headers'."""
    r = e2e_client.client.get(
        "/app/search",
        params={"q": "safe"},
        headers=e2e_client.xff_headers(**{"X-Custom-Input": "<script>alert(1)</script>"}),
    )
    assert r.status_code == 403
    data = r.json()
    assert data["detection_category"] == "XSS"
    assert data["matched_surface"] == "headers"


def test_t1_f1_1_04_json_body_extraction_and_inspection(e2e_client: Any) -> None:
    """T1-F1.1-04: JSON request body is extracted and inspected on surface='body'."""
    r = e2e_client.client.post(
        "/app/comment",
        json={"author": "alice", "comment": "<script>alert(1)</script>"},
        headers=e2e_client.xff_headers(),
    )
    assert r.status_code == 403
    data = r.json()
    assert data["detection_category"] == "XSS"
    assert data["matched_surface"] == "body"


def test_t1_f1_1_05_form_urlencoded_body_extraction(e2e_client: Any) -> None:
    """T1-F1.1-05: Form-urlencoded body is extracted and inspected on surface='body'."""
    r = e2e_client.client.post(
        "/app/login",
        data={"username": "admin' OR '1'='1", "password": "x"},
        headers=e2e_client.xff_headers(),
    )
    assert r.status_code == 403
    data = r.json()
    assert data["detection_category"] == "SQL_INJECTION"
    assert data["matched_surface"] == "body"


def test_t1_f1_1_06_plain_text_body_extraction(e2e_client: Any) -> None:
    """T1-F1.1-06: Plain-text body is extracted and inspected on surface='body'."""
    r = e2e_client.client.post(
        "/app/echo",
        content=b"127.0.0.1; cat /etc/passwd",
        headers=e2e_client.xff_headers(**{"Content-Type": "text/plain"}),
    )
    assert r.status_code == 403
    data = r.json()
    assert data["detection_category"] in ("COMMAND_INJECTION", "LFI")
    assert data["matched_surface"] == "body"


# =============================================================================
# F1.2 — 5-Category Signature Rule Catalog (6 tests)
# =============================================================================


def test_t1_f1_2_01_catalog_covers_all_five_categories(e2e_client: Any) -> None:
    """T1-F1.2-01: Default rule catalog includes all 5 required attack categories."""
    rules = e2e_client.client.get("/api/rules").json()["rules"]
    cats = {r["category"] for r in rules}
    assert {
        "SQL_INJECTION",
        "XSS",
        "LFI",
        "DIRECTORY_TRAVERSAL",
        "COMMAND_INJECTION",
    }.issubset(cats)


def test_t1_f1_2_02_sql_injection_across_query_and_body(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T1-F1.2-02: SQL_INJECTION detected across both query parameters and body."""
    r1 = e2e_client.client.get(
        "/app/search",
        params={"q": "' UNION SELECT username,password FROM users--"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 403
    assert r1.json()["detection_category"] == "SQL_INJECTION"

    r2 = e2e_client.client.post(
        "/app/login",
        json={"username": "admin' OR '1'='1", "password": "x"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 403
    assert r2.json()["detection_category"] == "SQL_INJECTION"


def test_t1_f1_2_03_xss_across_query_header_and_body(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T1-F1.2-03: XSS detected across query, headers, and body."""
    r_q = e2e_client.client.get(
        "/app/search",
        params={"q": "<script>alert(document.cookie)</script>"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r_q.status_code == 403
    assert r_q.json()["detection_category"] == "XSS"
    assert r_q.json()["matched_surface"] == "query"

    r_h = e2e_client.client.get(
        "/app/search",
        params={"q": "ok"},
        headers=e2e_client.xff_headers(
            ip_factory(), **{"X-Payload": "<img src=x onerror=alert(1)>"}
        ),
    )
    assert r_h.status_code == 403
    assert r_h.json()["detection_category"] == "XSS"
    assert r_h.json()["matched_surface"] == "headers"

    r_b = e2e_client.client.post(
        "/app/comment",
        json={"author": "eve", "comment": "<svg onload=alert(1)>"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r_b.status_code == 403
    assert r_b.json()["detection_category"] == "XSS"
    assert r_b.json()["matched_surface"] == "body"


def test_t1_f1_2_04_lfi_detection(e2e_client: Any, ip_factory: Any) -> None:
    """T1-F1.2-04: LFI signatures detect sensitive local files and php:// wrappers."""
    r1 = e2e_client.client.get(
        "/app/file",
        params={"name": "/etc/passwd"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 403
    assert r1.json()["detection_category"] == "LFI"

    r2 = e2e_client.client.get(
        "/app/file",
        params={"name": "php://filter/convert.base64-encode/resource=index.php"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 403
    assert r2.json()["detection_category"] == "LFI"


def test_t1_f1_2_05_directory_traversal_detection(
    e2e_server: Any, ip_factory: Any
) -> None:
    """T1-F1.2-05: DIRECTORY_TRAVERSAL detects relative dot-dot paths without LFI targets."""
    r1 = httpx.get(
        f"{e2e_server.base_url}/app/file",
        params={"name": "../../../app/config.ini"},
        headers={"X-Forwarded-For": ip_factory()},
        timeout=5.0,
    )
    assert r1.status_code == 403
    assert r1.json()["detection_category"] == "DIRECTORY_TRAVERSAL"

    status, _, raw_body = e2e_server.raw_request(
        "GET",
        "/app/files/..%2f..%2fsecret.txt",
        headers={"X-Forwarded-For": ip_factory()},
    )
    assert status == 403
    assert json.loads(raw_body.decode("utf-8"))["detection_category"] == "DIRECTORY_TRAVERSAL"


def test_t1_f1_2_06_command_injection_across_query_and_body(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T1-F1.2-06: COMMAND_INJECTION detected across query and body."""
    r1 = e2e_client.client.get(
        "/app/tools/ping",
        params={"host": "127.0.0.1;whoami"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 403
    assert r1.json()["detection_category"] == "COMMAND_INJECTION"

    r2 = e2e_client.client.post(
        "/app/tools/ping",
        data={"host": "8.8.8.8 && id"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 403
    assert r2.json()["detection_category"] == "COMMAND_INJECTION"


# =============================================================================
# F1.3 — Rule Evaluation, Classification & Decision Engine (5 tests)
# =============================================================================


def test_t1_f1_3_01_normal_requests_classified_normal_and_allowed(
    e2e_client: Any,
) -> None:
    """T1-F1.3-01: Benign requests across all /app endpoints return 200 and log normal/NONE/allow."""
    hdrs = e2e_client.xff_headers()
    responses = [
        e2e_client.client.get("/app/search", params={"q": "network security"}, headers=hdrs),
        e2e_client.client.get("/app/file", params={"name": "readme.txt"}, headers=hdrs),
        e2e_client.client.get("/app/tools/ping", params={"host": "127.0.0.1"}, headers=hdrs),
        e2e_client.client.post(
            "/app/login", json={"username": "alice", "password": "secret123"}, headers=hdrs
        ),
        e2e_client.client.post(
            "/app/comment", json={"author": "bob", "comment": "Great article!"}, headers=hdrs
        ),
    ]
    for resp in responses:
        assert resp.status_code == 200

    events = e2e_client.client.get("/api/events").json()["events"]
    assert len(events) == 5
    for ev in events:
        assert ev["classification"] == "normal"
        assert ev["detection_category"] == "NONE"
        assert ev["decision"] == "allow"


def test_t1_f1_3_02_malicious_request_classified_malicious_and_blocked(
    e2e_client: Any,
) -> None:
    """T1-F1.3-02: Malicious request yields 403 with malicious/SQL_INJECTION/block."""
    r = e2e_client.client.get(
        "/app/search", params={"q": "' OR 1=1--"}, headers=e2e_client.xff_headers()
    )
    assert r.status_code == 403
    body = r.json()
    assert body["classification"] == "malicious"
    assert body["decision"] == "block"
    assert body["detection_category"] == "SQL_INJECTION"


def test_t1_f1_3_03_lfi_prioritized_over_directory_traversal(e2e_client: Any) -> None:
    """T1-F1.3-03: LFI is prioritized as primary category over DIRECTORY_TRAVERSAL."""
    r = e2e_client.client.get(
        "/app/file",
        params={"name": "../../../../etc/passwd"},
        headers=e2e_client.xff_headers(),
    )
    assert r.status_code == 403
    body = r.json()
    assert body["detection_category"] == "LFI"
    events = e2e_client.client.get("/api/events").json()["events"]
    assert events[0]["detection_category"] == "LFI"
    assert "LFI" in events[0]["matched_categories"]


def test_t1_f1_3_04_suspicious_severity_alerts_without_blocking_by_default(
    make_client: Any, make_suspicious_rules_file: Any
) -> None:
    """T1-F1.3-04: Suspicious request under default suspicious_action='allow' returns 200 and emits alert."""
    rules_path, token = make_suspicious_rules_file(include_default_rules=True)
    bundle = make_client(rules_path=rules_path, suspicious_action="allow")
    r = bundle.client.get("/app/search", params={"q": token}, headers=bundle.xff_headers())
    assert r.status_code == 200

    events = bundle.client.get("/api/events").json()["events"]
    assert len(events) == 1
    assert events[0]["classification"] == "suspicious"
    assert events[0]["decision"] == "allow"

    alerts = bundle.client.get("/api/alerts").json()["alerts"]
    assert len(alerts) == 1
    assert alerts[0]["decision"] == "allow"


def test_t1_f1_3_05_multi_surface_evaluation_in_single_request(e2e_client: Any) -> None:
    """T1-F1.3-05: Benign query + malicious body is detected on surface='body'."""
    r = e2e_client.client.post(
        "/app/echo",
        params={"q": "ok"},
        json={"cmd": "; uname -a"},
        headers=e2e_client.xff_headers(),
    )
    assert r.status_code == 403
    body = r.json()
    assert body["matched_surface"] == "body"
    assert body["detection_category"] == "COMMAND_INJECTION"


# =============================================================================
# F2.1 — Client IP Resolution (5 tests)
# =============================================================================


def test_t1_f2_1_01_socket_remote_addr_fallback(e2e_server: Any) -> None:
    """T1-F2.1-01: resolve_client_ip and e2e_server use remote_addr when proxy headers absent."""
    resolve_client_ip = h.import_sut_attr("sentinelshield.rate_limiter", "resolve_client_ip")
    assert resolve_client_ip("192.168.1.50", {}, trust_proxy_headers=True) == "192.168.1.50"

    r = httpx.get(f"{e2e_server.base_url}/app/search", params={"q": "ok"}, timeout=5.0)
    assert r.status_code == 200
    events = httpx.get(f"{e2e_server.base_url}/api/events", timeout=5.0).json()["events"]
    assert events[0]["source_ip"] == "127.0.0.1"


def test_t1_f2_1_02_x_forwarded_for_single_ip_honored(e2e_client: Any) -> None:
    """T1-F2.1-02: Single X-Forwarded-For IP is recorded when trust_proxy_headers=True."""
    r = e2e_client.client.get(
        "/app/search", params={"q": "ok"}, headers={"X-Forwarded-For": "203.0.113.10"}
    )
    assert r.status_code == 200
    events = e2e_client.client.get("/api/events").json()["events"]
    assert events[0]["source_ip"] == "203.0.113.10"


def test_t1_f2_1_03_x_forwarded_for_chain_extracts_leftmost(e2e_client: Any) -> None:
    """T1-F2.1-03: Multi-hop X-Forwarded-For chain extracts leftmost client IP."""
    r = e2e_client.client.get(
        "/app/search",
        params={"q": "ok"},
        headers={"X-Forwarded-For": "198.51.100.7, 10.0.0.1, 172.16.0.2"},
    )
    assert r.status_code == 200
    events = e2e_client.client.get("/api/events").json()["events"]
    assert events[0]["source_ip"] == "198.51.100.7"


def test_t1_f2_1_04_x_test_client_ip_honored(e2e_client: Any) -> None:
    """T1-F2.1-04: X-Test-Client-IP is honored when X-Forwarded-For is absent."""
    r = e2e_client.client.get(
        "/app/search", params={"q": "ok"}, headers={"X-Test-Client-IP": "198.51.100.25"}
    )
    assert r.status_code == 200
    events = e2e_client.client.get("/api/events").json()["events"]
    assert events[0]["source_ip"] == "198.51.100.25"


def test_t1_f2_1_05_untrusted_proxy_headers_ignored(make_e2e_server: Any) -> None:
    """T1-F2.1-05: trust_proxy_headers=False ignores X-Forwarded-For & X-Test-Client-IP."""
    srv = make_e2e_server(trust_proxy_headers=False)
    r = httpx.get(
        f"{srv.base_url}/app/search",
        params={"q": "ok"},
        headers={
            "X-Forwarded-For": "203.0.113.99",
            "X-Test-Client-IP": "203.0.113.88",
        },
        timeout=5.0,
    )
    assert r.status_code == 200
    events = httpx.get(f"{srv.base_url}/api/events", timeout=5.0).json()["events"]
    assert events[0]["source_ip"] == "127.0.0.1"


# =============================================================================
# F2.2 — Sliding-Window Rate Limiter & Flood Detector (5 tests)
# =============================================================================


def test_t1_f2_2_01_requests_up_to_limit_allowed(make_client: Any) -> None:
    """T1-F2.2-01: Up to rate_limit_max_requests distinct normal requests are allowed."""
    bundle = make_client(
        rate_limit_max_requests=5,
        rate_limit_window_seconds=60,
        scan_threshold=50,
        brute_force_threshold=50,
    )
    hdrs = bundle.xff_headers()
    for i in range(5):
        r = bundle.client.get("/app/search", params={"q": f"a{i}"}, headers=hdrs)
        assert r.status_code == 200

    flagged = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    assert not any(f["source_ip"] == bundle.client_ip and f["status"] != "clean" for f in flagged)


def test_t1_f2_2_02_exceeding_limit_triggers_429_rate_limit(make_client: Any) -> None:
    """T1-F2.2-02: Request N+1 triggers HTTP 429 RATE_LIMIT block."""
    bundle = make_client(
        rate_limit_max_requests=5,
        rate_limit_window_seconds=60,
        scan_threshold=50,
        brute_force_threshold=50,
    )
    hdrs = bundle.xff_headers()
    for i in range(5):
        assert bundle.client.get("/app/search", params={"q": f"a{i}"}, headers=hdrs).status_code == 200

    r6 = bundle.client.get("/app/search", params={"q": "a6"}, headers=hdrs)
    assert r6.status_code == 429
    body = r6.json()
    assert body["decision"] == "block"
    assert body["detection_category"] == "RATE_LIMIT"
    assert body["ip_status"] in ("temporary_flagged", "permanent_flagged")


def test_t1_f2_2_03_rate_limits_isolated_per_ip(
    make_client: Any, ip_factory: Any
) -> None:
    """T1-F2.2-03: Exhausting rate limit on IP1 does not affect IP2."""
    bundle = make_client(rate_limit_max_requests=3, brute_force_threshold=50, scan_threshold=50)
    ip1, ip2 = ip_factory(), ip_factory()
    for i in range(3):
        assert (
            bundle.client.get(
                "/app/search", params={"q": f"k{i}"}, headers=bundle.xff_headers(ip1)
            ).status_code
            == 200
        )
    assert (
        bundle.client.get(
            "/app/search", params={"q": "k3"}, headers=bundle.xff_headers(ip1)
        ).status_code
        == 429
    )

    r_ip2 = bundle.client.get("/app/search", params={"q": "ok"}, headers=bundle.xff_headers(ip2))
    assert r_ip2.status_code == 200


def test_t1_f2_2_04_sliding_window_and_temp_ban_expiry(make_settings: Any) -> None:
    """T1-F2.2-04: RateLimiter allows traffic once window and temp_ban_seconds expire."""
    rate_limiter_cls = h.import_sut_attr("sentinelshield.rate_limiter", "RateLimiter")
    settings = make_settings(
        rate_limit_max_requests=2,
        rate_limit_window_seconds=2,
        temp_ban_seconds=2,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    rl = rate_limiter_cls(settings)
    ip = "10.200.99.1"
    assert rl.check_request(ip, "GET", "/app/search", b"1", now=100.0).allowed is True
    assert rl.check_request(ip, "GET", "/app/search", b"2", now=100.2).allowed is True
    d3 = rl.check_request(ip, "GET", "/app/search", b"3", now=100.5)
    assert d3.allowed is False
    d4 = rl.check_request(ip, "GET", "/app/search", b"4", now=103.5)
    assert d4.allowed is True


def test_t1_f2_2_05_rate_limit_generates_event_and_alert(make_client: Any) -> None:
    """T1-F2.2-05: 429 rate-limit block persists SecurityEvent and AlertEvent."""
    bundle = make_client(rate_limit_max_requests=3, brute_force_threshold=50, scan_threshold=50)
    hdrs = bundle.xff_headers()
    for i in range(3):
        bundle.client.get("/app/search", params={"q": f"x{i}"}, headers=hdrs)
    r4 = bundle.client.get("/app/search", params={"q": "x3"}, headers=hdrs)
    assert r4.status_code == 429

    events = bundle.client.get("/api/events").json()["events"]
    rl_events = [e for e in events if e["status_code"] == 429]
    assert len(rl_events) == 1
    assert rl_events[0]["decision"] == "block"
    assert rl_events[0]["detection_category"] == "RATE_LIMIT"
    assert rl_events[0]["matched_surface"] == "rate_limiter"

    alerts = bundle.client.get("/api/alerts").json()["alerts"]
    assert any(a["category"] == "RATE_LIMIT" and a["decision"] == "block" for a in alerts)
    assert len(h.read_jsonl_events(Path(bundle.settings.log_path))) == 4


# =============================================================================
# F2.3 — Patterned Abuse Detector (5 tests)
# =============================================================================


def test_t1_f2_3_01_identical_repeated_login_triggers_brute_force(
    make_client: Any,
) -> None:
    """T1-F2.3-01: Repeated identical POST /app/login triggers BRUTE_FORCE 429."""
    bundle = make_client(
        brute_force_threshold=4, rate_limit_max_requests=50, scan_threshold=50
    )
    hdrs = bundle.xff_headers()
    statuses: list[int] = []
    first_429_body: dict[str, Any] = {}
    for _ in range(5):
        r = bundle.client.post(
            "/app/login",
            json={"username": "admin", "password": "wrong"},
            headers=hdrs,
        )
        statuses.append(r.status_code)
        if r.status_code == 429 and not first_429_body:
            first_429_body = r.json()

    assert 429 in statuses
    assert statuses[-1] == 429
    assert first_429_body["detection_category"] == "BRUTE_FORCE"


def test_t1_f2_3_02_identical_repeated_get_triggers_brute_force(make_client: Any) -> None:
    """T1-F2.3-02: Repeated identical GET requests trigger BRUTE_FORCE."""
    bundle = make_client(
        brute_force_threshold=4, rate_limit_max_requests=50, scan_threshold=50
    )
    hdrs = bundle.xff_headers()
    statuses: list[int] = []
    first_429_body: dict[str, Any] = {}
    for _ in range(5):
        r = bundle.client.get("/app/search", params={"q": "probe"}, headers=hdrs)
        statuses.append(r.status_code)
        if r.status_code == 429 and not first_429_body:
            first_429_body = r.json()

    assert 429 in statuses
    assert first_429_body["detection_category"] == "BRUTE_FORCE"


def test_t1_f2_3_03_probing_distinct_paths_triggers_automated_scanning(
    make_client: Any,
) -> None:
    """T1-F2.3-03: Probing distinct /app/* paths triggers AUTOMATED_SCANNING."""
    bundle = make_client(
        scan_threshold=5, rate_limit_max_requests=50, brute_force_threshold=50
    )
    hdrs = bundle.xff_headers()
    statuses: list[int] = []
    first_429_body: dict[str, Any] = {}
    for i in range(6):
        r = bundle.client.get(f"/app/nonexistent_{i}", headers=hdrs)
        statuses.append(r.status_code)
        if r.status_code == 429 and not first_429_body:
            first_429_body = r.json()

    assert 429 in statuses
    assert first_429_body["detection_category"] == "AUTOMATED_SCANNING"


def test_t1_f2_3_04_varying_payloads_on_same_path_not_flagged(make_client: Any) -> None:
    """T1-F2.3-04: Distinct POST body payloads on /app/echo do not trigger brute-force or scan."""
    bundle = make_client(
        brute_force_threshold=3, rate_limit_max_requests=20, scan_threshold=20
    )
    hdrs = bundle.xff_headers()
    for i in range(5):
        r = bundle.client.post("/app/echo", json={"item": f"val_{i}"}, headers=hdrs)
        assert r.status_code == 200


def test_t1_f2_3_05_abuse_detection_logs_events_alerts_and_reasons(
    make_client: Any, ip_factory: Any
) -> None:
    """T1-F2.3-05: BRUTE_FORCE and AUTOMATED_SCANNING produce events, alerts, and flagged reasons."""
    bundle = make_client(
        brute_force_threshold=3, scan_threshold=4, rate_limit_max_requests=50
    )
    ip_bf = ip_factory()
    ip_scan = ip_factory()

    for _ in range(4):
        bundle.client.post(
            "/app/login",
            json={"username": "u", "password": "p"},
            headers=bundle.xff_headers(ip_bf),
        )
    for i in range(5):
        bundle.client.get(f"/app/probe_{i}", headers=bundle.xff_headers(ip_scan))

    events = bundle.client.get("/api/events").json()["events"]
    cats = {e["detection_category"] for e in events}
    assert "BRUTE_FORCE" in cats
    assert "AUTOMATED_SCANNING" in cats

    alerts = bundle.client.get("/api/alerts").json()["alerts"]
    alert_cats = {a["category"] for a in alerts}
    assert "BRUTE_FORCE" in alert_cats
    assert "AUTOMATED_SCANNING" in alert_cats

    flagged = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    ips_flagged = {f["source_ip"] for f in flagged}
    assert ip_bf in ips_flagged
    assert ip_scan in ips_flagged


# =============================================================================
# F2.4 — Temporary & Permanent IP Flagging State Machine (5 tests)
# =============================================================================


def test_t1_f2_4_01_initial_state_clean_and_benign_stays_unflagged(
    e2e_client: Any,
) -> None:
    """T1-F2.4-01: Benign requests keep IP unflagged / clean."""
    hdrs = e2e_client.xff_headers()
    for i in range(3):
        assert e2e_client.client.get("/app/search", params={"q": f"clean_{i}"}, headers=hdrs).status_code == 200

    flagged = e2e_client.client.get("/api/flagged-ips").json()["flagged_ips"]
    assert not any(
        f["source_ip"] == e2e_client.client_ip and f["status"] != "clean" for f in flagged
    )


def test_t1_f2_4_02_first_violation_transitions_to_temporary_flagged(
    make_client: Any,
) -> None:
    """T1-F2.4-02: First rate-limit violation transitions clean -> temporary_flagged."""
    bundle = make_client(
        rate_limit_max_requests=2,
        temp_ban_seconds=60,
        perm_ban_violation_threshold=3,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers()
    bundle.client.get("/app/search", params={"q": "1"}, headers=hdrs)
    bundle.client.get("/app/search", params={"q": "2"}, headers=hdrs)
    r3 = bundle.client.get("/app/search", params={"q": "3"}, headers=hdrs)
    assert r3.status_code == 429
    assert r3.json()["ip_status"] == "temporary_flagged"

    flagged = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    entry = next(f for f in flagged if f["source_ip"] == bundle.client_ip)
    assert entry["status"] == "temporary_flagged"
    assert entry["violation_count"] == 1
    assert entry["expires_at"] is not None


def test_t1_f2_4_03_repeated_malicious_blocks_escalate_ip_to_flagged(
    make_client: Any,
) -> None:
    """T1-F2.4-03: Repeated malicious 403 violations escalate IP so normal requests get 429."""
    bundle = make_client(perm_ban_violation_threshold=3, rate_limit_max_requests=50)
    hdrs = bundle.xff_headers()
    for i in range(2):
        r = bundle.client.get(
            "/app/search", params={"q": f"' OR {i}={i}--"}, headers=hdrs
        )
        assert r.status_code == 403

    r_norm = bundle.client.get("/app/search", params={"q": "clean"}, headers=hdrs)
    assert r_norm.status_code == 429
    assert r_norm.json()["ip_status"] in ("temporary_flagged", "permanent_flagged")


def test_t1_f2_4_04_temp_ban_ttl_expiration_restores_clean_access(
    make_client: Any,
) -> None:
    """T1-F2.4-04: Temporary flag expires after temp_ban_seconds and restores access."""
    bundle = make_client(
        rate_limit_max_requests=2,
        rate_limit_window_seconds=1,
        temp_ban_seconds=1,
        perm_ban_violation_threshold=3,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers()
    bundle.client.get("/app/search", params={"q": "1"}, headers=hdrs)
    bundle.client.get("/app/search", params={"q": "2"}, headers=hdrs)
    r3 = bundle.client.get("/app/search", params={"q": "3"}, headers=hdrs)
    assert r3.status_code == 429

    time.sleep(1.25)
    r_after = bundle.client.get("/app/search", params={"q": "4"}, headers=hdrs)
    assert r_after.status_code == 200


def test_t1_f2_4_05_reaching_perm_ban_threshold_transitions_to_permanent(
    make_client: Any,
) -> None:
    """T1-F2.4-05: Reaching perm_ban_violation_threshold sets permanent_flagged with expires_at=None."""
    bundle = make_client(
        rate_limit_max_requests=1,
        rate_limit_window_seconds=1,
        temp_ban_seconds=1,
        perm_ban_violation_threshold=2,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers()
    assert bundle.client.get("/app/search", params={"q": "a"}, headers=hdrs).status_code == 200
    assert bundle.client.get("/app/search", params={"q": "b"}, headers=hdrs).status_code == 429

    time.sleep(1.2)
    assert bundle.client.get("/app/search", params={"q": "c"}, headers=hdrs).status_code == 200
    r_perm = bundle.client.get("/app/search", params={"q": "d"}, headers=hdrs)
    assert r_perm.status_code == 429
    assert r_perm.json()["ip_status"] == "permanent_flagged"

    flagged = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    entry = next(f for f in flagged if f["source_ip"] == bundle.client_ip)
    assert entry["status"] == "permanent_flagged"
    assert entry["expires_at"] is None


# =============================================================================
# F3.1 — Structured Security & Audit Logger (6 tests)
# =============================================================================


def test_t1_f3_1_01_normal_request_dual_persistence(e2e_client: Any) -> None:
    """T1-F3.1-01: Normal request is persisted identically to JSONL and SQLite."""
    r = e2e_client.client.get(
        "/app/search",
        params={"q": "python tutorial"},
        headers=e2e_client.xff_headers("10.0.0.10"),
    )
    assert r.status_code == 200

    jsonl = h.read_jsonl_events(Path(e2e_client.settings.log_path))
    sqlite_rows = h.query_sqlite_events(Path(e2e_client.settings.db_path))
    assert len(jsonl) == 1
    assert len(sqlite_rows) == 1

    ev = jsonl[0]
    h.parse_utc_iso8601(ev["timestamp"])
    assert ev["source_ip"] == "10.0.0.10"
    assert ev["method"] == "GET"
    assert ev["path"] == "/app/search"
    assert ev["classification"] == "normal"
    assert ev["detection_category"] == "NONE"
    assert ev["decision"] == "allow"
    assert ev["status_code"] == 200
    assert ev["ip_status"] == "clean"
    assert sqlite_rows[0]["event_id"] == ev["event_id"]


def test_t1_f3_1_02_malicious_block_logging_and_evidence(e2e_client: Any) -> None:
    """T1-F3.1-02: Malicious 403 block logs evidence, rules, and matching event_id."""
    r = e2e_client.client.get(
        "/app/search",
        params={"q": "' UNION SELECT username, password FROM users --"},
        headers=e2e_client.xff_headers("10.0.0.11"),
    )
    assert r.status_code == 403
    resp_event_id = r.json()["event_id"]

    jsonl = h.read_jsonl_events(Path(e2e_client.settings.log_path))
    sqlite_rows = h.query_sqlite_events(Path(e2e_client.settings.db_path))
    assert len(jsonl) == 1 and len(sqlite_rows) == 1
    for rec in (jsonl[0], sqlite_rows[0]):
        assert rec["event_id"] == resp_event_id
        assert rec["decision"] == "block"
        assert rec["status_code"] == 403
        assert rec["classification"] == "malicious"
        assert rec["detection_category"] == "SQL_INJECTION"
        assert rec["matched_surface"] == "query"
        assert rec["evidence"]


def test_t1_f3_1_03_rate_limit_block_logging_429(make_client: Any) -> None:
    """T1-F3.1-03: Rate-limit 429 block records RATE_LIMIT and rate_limiter surface."""
    bundle = make_client(
        rate_limit_max_requests=3,
        rate_limit_window_seconds=60,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers("10.0.0.12")
    for _ in range(3):
        assert bundle.client.get("/app/search", params={"q": "ok"}, headers=hdrs).status_code == 200
    r4 = bundle.client.get("/app/search", params={"q": "ok2"}, headers=hdrs)
    assert r4.status_code == 429

    jsonl = h.read_jsonl_events(Path(bundle.settings.log_path))
    sqlite_rows = h.query_sqlite_events(Path(bundle.settings.db_path))
    assert jsonl[-1]["status_code"] == 429
    assert jsonl[-1]["decision"] == "block"
    assert jsonl[-1]["detection_category"] == "RATE_LIMIT"
    assert jsonl[-1]["matched_surface"] == "rate_limiter"
    assert jsonl[-1]["ip_status"] == "temporary_flagged"
    assert sqlite_rows[-1]["event_id"] == jsonl[-1]["event_id"]


def test_t1_f3_1_04_jsonl_sqlite_parity_across_mixed_traffic(
    make_client: Any, ip_factory: Any
) -> None:
    """T1-F3.1-04: 1:1 parity between JSONL and SQLite across 8 mixed requests."""
    bundle = make_client(rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50)
    c = bundle.client
    c.get("/app/search", params={"q": "hello"}, headers=bundle.xff_headers(ip_factory()))
    c.get("/app/file", params={"name": "readme.txt"}, headers=bundle.xff_headers(ip_factory()))
    c.get("/app/search", params={"q": "' OR 1=1--"}, headers=bundle.xff_headers(ip_factory()))
    c.get("/app/search", params={"q": "<script>alert(1)</script>"}, headers=bundle.xff_headers(ip_factory()))
    c.get("/app/file", params={"name": "/etc/passwd"}, headers=bundle.xff_headers(ip_factory()))
    c.get("/app/file", params={"name": "../../../app/secret.txt"}, headers=bundle.xff_headers(ip_factory()))
    c.get("/app/tools/ping", params={"host": "127.0.0.1;whoami"}, headers=bundle.xff_headers(ip_factory()))
    ip_rl = ip_factory()
    c.get("/app/search", params={"q": "r1"}, headers=bundle.xff_headers(ip_rl))
    c.get("/app/search", params={"q": "r2"}, headers=bundle.xff_headers(ip_rl))
    c.get("/app/search", params={"q": "r3"}, headers=bundle.xff_headers(ip_rl))

    jsonl = h.read_jsonl_events(Path(bundle.settings.log_path))
    sqlite_rows = h.query_sqlite_events(Path(bundle.settings.db_path))
    assert len(jsonl) == len(sqlite_rows) == 10

    key_fn = lambda r: (r["event_id"], r["decision"], r["detection_category"], r["status_code"], r["source_ip"])
    assert {key_fn(r) for r in jsonl} == {key_fn(r) for r in sqlite_rows}


def test_t1_f3_1_05_body_surface_audit_fields(e2e_client: Any) -> None:
    """T1-F3.1-05: POST /app/comment XSS attack logs POST, path, body surface, and XSS."""
    r = e2e_client.client.post(
        "/app/comment",
        json={"author": "eve", "comment": "<script>alert(1)</script>"},
        headers=e2e_client.xff_headers(),
    )
    assert r.status_code == 403
    jsonl = h.read_jsonl_events(Path(e2e_client.settings.log_path))
    sqlite_rows = h.query_sqlite_events(Path(e2e_client.settings.db_path))
    for rec in (jsonl[0], sqlite_rows[0]):
        assert rec["method"] == "POST"
        assert rec["path"] == "/app/comment"
        assert rec["matched_surface"] == "body"
        assert rec["detection_category"] == "XSS"
        assert rec["decision"] == "block"


def test_t1_f3_1_06_suspicious_audit_logging_under_allow(
    make_client: Any, make_suspicious_rules_file: Any
) -> None:
    """T1-F3.1-06: Suspicious request under allow logs classification='suspicious' and alert_id."""
    rules_path, token = make_suspicious_rules_file(include_default_rules=True)
    bundle = make_client(rules_path=rules_path, suspicious_action="allow")
    r = bundle.client.get("/app/search", params={"q": token}, headers=bundle.xff_headers())
    assert r.status_code == 200

    jsonl = h.read_jsonl_events(Path(bundle.settings.log_path))
    sqlite_rows = h.query_sqlite_events(Path(bundle.settings.db_path))
    for rec in (jsonl[0], sqlite_rows[0]):
        assert rec["classification"] == "suspicious"
        assert rec["decision"] == "allow"
        assert rec["status_code"] == 200
        assert len(rec["matched_rules"]) >= 1
        assert rec["alert_id"] is not None


# =============================================================================
# F3.2 — Alert Generator (6 tests)
# =============================================================================


def test_t1_f3_2_01_malicious_block_generates_high_or_critical_alert(
    e2e_client: Any,
) -> None:
    """T1-F3.2-01: Malicious 403 generates high/critical alert linked by event_id."""
    r = e2e_client.client.get(
        "/app/tools/ping",
        params={"host": "127.0.0.1;cat /etc/passwd"},
        headers=e2e_client.xff_headers("10.0.1.1"),
    )
    assert r.status_code == 403
    ev_id = r.json()["event_id"]

    alerts = e2e_client.client.get("/api/alerts").json()["alerts"]
    assert len(alerts) >= 1
    a = alerts[0]
    assert a["source_ip"] == "10.0.1.1"
    assert a["severity"] in ("high", "critical")
    assert a["category"] in ("COMMAND_INJECTION", "LFI")
    assert a["decision"] == "block"
    assert a["event_id"] == ev_id


def test_t1_f3_2_02_suspicious_request_generates_low_or_medium_alert(
    make_client: Any, make_suspicious_rules_file: Any
) -> None:
    """T1-F3.2-02: Suspicious request generates low/medium alert with allow decision."""
    rules_path, token = make_suspicious_rules_file(include_default_rules=True)
    bundle = make_client(rules_path=rules_path, suspicious_action="allow")
    r = bundle.client.get("/app/search", params={"q": token}, headers=bundle.xff_headers())
    assert r.status_code == 200

    alerts = bundle.client.get("/api/alerts").json()["alerts"]
    assert len(alerts) == 1
    assert alerts[0]["severity"] in ("low", "medium")
    assert alerts[0]["decision"] == "allow"


def test_t1_f3_2_03_temporary_ip_flagging_emits_alert(make_client: Any) -> None:
    """T1-F3.2-03: Rate-limit temporary flagging emits RATE_LIMIT block alert."""
    bundle = make_client(
        rate_limit_max_requests=2,
        rate_limit_window_seconds=60,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers("10.0.1.2")
    bundle.client.get("/app/search", params={"q": "1"}, headers=hdrs)
    bundle.client.get("/app/search", params={"q": "2"}, headers=hdrs)
    r3 = bundle.client.get("/app/search", params={"q": "3"}, headers=hdrs)
    assert r3.status_code == 429

    alerts = bundle.client.get("/api/alerts").json()["alerts"]
    assert any(
        a["source_ip"] == "10.0.1.2"
        and a["category"] == "RATE_LIMIT"
        and a["decision"] == "block"
        for a in alerts
    )


def test_t1_f3_2_04_permanent_escalation_emits_high_or_critical_alert(
    make_client: Any,
) -> None:
    """T1-F3.2-04: Escalating to permanent_flagged emits high/critical alert."""
    bundle = make_client(
        perm_ban_violation_threshold=3,
        temp_ban_seconds=1,
        rate_limit_max_requests=50,
    )
    hdrs = bundle.xff_headers("10.0.1.3")
    for i in range(2):
        r = bundle.client.get("/app/search", params={"q": f"' OR {i}={i}--"}, headers=hdrs)
        assert r.status_code == 403

    time.sleep(1.25)
    r3 = bundle.client.get("/app/search", params={"q": "' OR 2=2--"}, headers=hdrs)
    assert r3.status_code == 403

    r4 = bundle.client.get("/app/search", params={"q": "check"}, headers=hdrs)
    assert r4.status_code == 429
    assert r4.json()["ip_status"] == "permanent_flagged"

    alerts = bundle.client.get("/api/alerts").json()["alerts"]
    assert any(
        a["source_ip"] == "10.0.1.3" and a["severity"] in ("high", "critical")
        for a in alerts
    )


def test_t1_f3_2_05_normal_traffic_emits_zero_alerts(e2e_client: Any) -> None:
    """T1-F3.2-05: Benign requests produce zero alerts and active_alerts_count == 0."""
    hdrs = e2e_client.xff_headers()
    for path, params in (
        ("/app", None),
        ("/app/search", {"q": "notes"}),
        ("/app/file", {"name": "readme.txt"}),
        ("/app/tools/ping", {"host": "127.0.0.1"}),
        ("/app/search", {"q": "firewall"}),
    ):
        assert e2e_client.client.get(path, params=params, headers=hdrs).status_code == 200

    assert e2e_client.client.get("/api/alerts").json() == {"alerts": []}
    assert e2e_client.client.get("/api/stats").json()["active_alerts_count"] == 0


def test_t1_f3_2_06_alert_schema_and_utc_timestamp_validity(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T1-F3.2-06: Generated alerts have unique IDs, UTC timestamps, valid enums."""
    e2e_client.client.get(
        "/app/search", params={"q": "' OR 1=1--"}, headers=e2e_client.xff_headers(ip_factory())
    )
    e2e_client.client.get(
        "/app/search",
        params={"q": "<script>alert(1)</script>"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    e2e_client.client.get(
        "/app/tools/ping",
        params={"host": "127.0.0.1;whoami"},
        headers=e2e_client.xff_headers(ip_factory()),
    )

    alerts = e2e_client.client.get("/api/alerts").json()["alerts"]
    assert len(alerts) == 3
    ids = [a["alert_id"] for a in alerts]
    assert len(set(ids)) == 3
    for a in alerts:
        h.parse_utc_iso8601(a["timestamp"])
        assert a["severity"] in ("low", "medium", "high", "critical")
        assert a["decision"] in ("allow", "block")


# =============================================================================
# F3.3 — Aggregation API & Metrics Exporter (6 tests)
# =============================================================================


def test_t1_f3_3_01_api_stats_schema_and_arithmetic_accuracy(
    make_client: Any, make_suspicious_rules_file: Any, ip_factory: Any
) -> None:
    """T1-F3.3-01: /api/stats returns exact counts across normal, malicious, suspicious, and 429."""
    rules_path, token = make_suspicious_rules_file(include_default_rules=True)
    bundle2 = make_client(
        rules_path=rules_path,
        suspicious_action="allow",
        rate_limit_max_requests=2,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    c2 = bundle2.client
    ip_rl = ip_factory()
    # 2 normal on ip_rl + 1 normal on another IP = 3 normal
    c2.get("/app/search", params={"q": "n1"}, headers=bundle2.xff_headers(ip_rl))
    c2.get("/app/search", params={"q": "n2"}, headers=bundle2.xff_headers(ip_rl))
    c2.get("/app/search", params={"q": "n3"}, headers=bundle2.xff_headers(ip_factory()))
    # 1 rate-limit block on ip_rl
    assert c2.get("/app/search", params={"q": "n4"}, headers=bundle2.xff_headers(ip_rl)).status_code == 429
    # 2 malicious
    c2.get("/app/search", params={"q": "' OR 1=1--"}, headers=bundle2.xff_headers(ip_factory()))
    c2.post(
        "/app/comment",
        json={"author": "x", "comment": "<script>alert(1)</script>"},
        headers=bundle2.xff_headers(ip_factory()),
    )
    # 1 suspicious
    c2.get("/app/search", params={"q": token}, headers=bundle2.xff_headers(ip_factory()))

    stats = c2.get("/api/stats").json()
    for key in (
        "total_requests",
        "allowed_requests",
        "blocked_requests",
        "malicious_requests",
        "suspicious_requests",
        "flagged_ips_count",
        "active_alerts_count",
        "category_counts",
        "surface_counts",
        "traffic_trend",
    ):
        assert key in stats
    assert stats["total_requests"] == 7
    assert stats["allowed_requests"] == 4
    assert stats["blocked_requests"] == 3
    assert stats["malicious_requests"] >= 2
    assert stats["suspicious_requests"] >= 1
    assert stats["malicious_requests"] + stats["suspicious_requests"] in (3, 4)
    assert stats["flagged_ips_count"] >= 1
    assert stats["active_alerts_count"] >= 3
    assert isinstance(stats["traffic_trend"], list) and len(stats["traffic_trend"]) >= 1


def test_t1_f3_3_02_api_events_filtering(e2e_client: Any, ip_factory: Any) -> None:
    """T1-F3.3-02: /api/events supports decision, category, and limit filters."""
    c = e2e_client.client
    for i in range(3):
        c.get("/app/search", params={"q": f"safe{i}"}, headers=e2e_client.xff_headers(ip_factory()))
    for _ in range(2):
        c.get("/app/search", params={"q": "' OR 1=1--"}, headers=e2e_client.xff_headers(ip_factory()))
    for _ in range(2):
        c.get(
            "/app/search",
            params={"q": "<script>alert(1)</script>"},
            headers=e2e_client.xff_headers(ip_factory()),
        )

    blocked = c.get("/api/events", params={"decision": "block"}).json()["events"]
    assert len(blocked) == 4
    assert all(e["decision"] == "block" for e in blocked)

    sqli = c.get("/api/events", params={"category": "SQL_INJECTION"}).json()["events"]
    assert len(sqli) == 2
    assert all(e["detection_category"] == "SQL_INJECTION" for e in sqli)

    xss_one = c.get(
        "/api/events", params={"decision": "block", "category": "XSS", "limit": 1}
    ).json()["events"]
    assert len(xss_one) == 1
    assert xss_one[0]["detection_category"] == "XSS"


def test_t1_f3_3_03_api_flagged_ips_schema_and_state(make_client: Any) -> None:
    """T1-F3.3-03: /api/flagged-ips accurately reports flagged IP details."""
    bundle = make_client(rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50)
    hdrs = bundle.xff_headers("10.0.2.1")
    for i in range(3):
        bundle.client.get("/app/search", params={"q": f"p{i}"}, headers=hdrs)

    flagged = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    entry = next(f for f in flagged if f["source_ip"] == "10.0.2.1")
    assert entry["status"] in ("temporary_flagged", "permanent_flagged")
    assert entry["violation_count"] >= 1
    assert entry["total_requests"] >= 3
    assert len(entry["reasons"]) >= 1
    assert entry["expires_at"] is not None


def test_t1_f3_3_04_api_rules_exposes_all_categories(e2e_client: Any) -> None:
    """T1-F3.3-04: /api/rules returns valid catalog covering all 5 categories."""
    r = e2e_client.client.get("/api/rules")
    assert r.status_code == 200
    rules = r.json()["rules"]
    cats = {rule["category"] for rule in rules}
    assert {
        "SQL_INJECTION",
        "XSS",
        "LFI",
        "DIRECTORY_TRAVERSAL",
        "COMMAND_INJECTION",
    }.issubset(cats)


def test_t1_f3_3_05_metrics_prometheus_exposition_contract(
    make_client: Any, ip_factory: Any
) -> None:
    """T1-F3.3-05: /metrics exposes all contracted sentinelshield_* metric names and labels."""
    bundle = make_client(rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50)
    ip_rl = ip_factory()
    bundle.client.get("/app/search", params={"q": "n1"}, headers=bundle.xff_headers(ip_rl))
    bundle.client.get("/app/search", params={"q": "n2"}, headers=bundle.xff_headers(ip_rl))
    bundle.client.get("/app/search", params={"q": "n3"}, headers=bundle.xff_headers(ip_rl))
    bundle.client.get(
        "/app/search", params={"q": "' OR 1=1--"}, headers=bundle.xff_headers(ip_factory())
    )

    m_resp = bundle.client.get("/metrics")
    assert m_resp.status_code == 200
    assert "text/plain" in m_resp.headers.get("content-type", "")
    samples = h.parse_prometheus_samples(m_resp.text)

    expected_labels = {
        "sentinelshield_requests_total": {"decision", "classification", "category", "surface"},
        "sentinelshield_blocked_requests_total": {"category", "surface"},
        "sentinelshield_alerts_total": {"severity", "category"},
        "sentinelshield_rate_limit_blocks_total": {"reason"},
        "sentinelshield_ip_violations_total": {"source_ip", "category"},
        "sentinelshield_flagged_ips_active": {"status"},
    }
    for metric_name, req_keys in expected_labels.items():
        assert metric_name in samples, f"Missing metric {metric_name} in /metrics"
        first_labels, _ = samples[metric_name][0]
        assert req_keys.issubset(first_labels.keys()), (
            f"Metric {metric_name} missing label keys {req_keys - set(first_labels.keys())}"
        )

    assert "sentinelshield_request_inspection_duration_seconds_count" in samples
    assert "sentinelshield_request_inspection_duration_seconds_sum" in samples
    assert "sentinelshield_request_inspection_duration_seconds_bucket" in samples


def test_t1_f3_3_06_health_endpoint(e2e_client: Any) -> None:
    """T1-F3.3-06: GET /health returns 200 with healthy JSON status."""
    r = e2e_client.client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert isinstance(data, dict)
    assert str(data.get("status", "")).lower() in ("ok", "healthy")


# =============================================================================
# F3.4 — Dynamic Web Dashboard (6 tests)
# =============================================================================


def test_t1_f3_4_01_dashboard_html_structure_and_telemetry_sections(
    e2e_client: Any,
) -> None:
    """T1-F3.4-01: /dashboard serves HTML containing required telemetry sections."""
    r = e2e_client.client.get("/dashboard")
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")
    lower = r.text.lower()
    for term in ("malicious", "blocked", "category", "trend", "flagged"):
        assert term in lower, f"Dashboard HTML missing telemetry term {term!r}"


def test_t1_f3_4_02_static_css_and_js_asset_delivery(e2e_client: Any) -> None:
    """T1-F3.4-02: /dashboard references static CSS & JS and both serve HTTP 200."""
    dash = e2e_client.client.get("/dashboard")
    assert dash.status_code == 200
    parser = _LinkAndFormParser()
    parser.feed(dash.text)
    assert any("style.css" in href for href in parser.links)
    assert any("dashboard.js" in src for src in parser.scripts)

    css = e2e_client.client.get("/static/css/style.css")
    js = e2e_client.client.get("/static/js/dashboard.js")
    assert css.status_code == 200 and len(css.text.strip()) > 0
    assert js.status_code == 200 and len(js.text.strip()) > 0


def test_t1_f3_4_03_offline_safe_zero_external_cdns(e2e_client: Any) -> None:
    """T1-F3.4-03: UI HTML, CSS, and JS contain zero external CDN dependencies."""
    banned = (
        "https://cdn.",
        "http://cdn.",
        "unpkg.com",
        "cdnjs.",
        "fonts.googleapis",
        "jsdelivr",
        "bootstrapcdn",
        "ajax.googleapis",
    )
    for route in ("/dashboard", "/app", "/static/js/dashboard.js", "/static/css/style.css"):
        r = e2e_client.client.get(route)
        assert r.status_code == 200
        body_low = r.text.lower()
        for token in banned:
            assert token not in body_low, f"External CDN reference {token!r} found in {route}"


def test_t1_f3_4_04_dashboard_js_polling_and_api_integration(e2e_client: Any) -> None:
    """T1-F3.4-04: dashboard.js polls /api/stats, /api/events, /api/alerts, /api/flagged-ips."""
    js = e2e_client.client.get("/static/js/dashboard.js").text
    assert "fetch(" in js
    assert "setInterval" in js
    for endpoint in ("/api/stats", "/api/events", "/api/alerts", "/api/flagged-ips"):
        assert endpoint in js


def test_t1_f3_4_05_stored_reflected_xss_safety_in_dashboard(e2e_client: Any) -> None:
    """T1-F3.4-05: Attack payloads do not appear unescaped inside /dashboard HTML."""
    hdrs = e2e_client.xff_headers()
    e2e_client.client.get(
        "/app/search", params={"q": "<script>window.__pwned=1</script>"}, headers=hdrs
    )
    e2e_client.client.post(
        "/app/comment",
        json={"author": "eve", "comment": "<img src=x onerror=alert(1)>"},
        headers=hdrs,
    )
    dash = e2e_client.client.get("/dashboard").text
    assert "<script>window.__pwned=1</script>" not in dash
    assert "<img src=x onerror=alert(1)>" not in dash


def test_t1_f3_4_06_dashboard_backing_apis_reflect_live_traffic(
    make_client: Any, ip_factory: Any
) -> None:
    """T1-F3.4-06: Dashboard APIs reflect live normal, SQLi, and brute-force counts."""
    bundle = make_client(brute_force_threshold=3, rate_limit_max_requests=50, scan_threshold=50)
    c = bundle.client
    c.get("/app/search", params={"q": "ok1"}, headers=bundle.xff_headers(ip_factory()))
    c.get("/app/search", params={"q": "ok2"}, headers=bundle.xff_headers(ip_factory()))
    c.get("/app/search", params={"q": "' OR 1=1--"}, headers=bundle.xff_headers(ip_factory()))
    c.get(
        "/app/search",
        params={"q": "' UNION SELECT 1,2--"},
        headers=bundle.xff_headers(ip_factory()),
    )
    ip_bf = ip_factory()
    for _ in range(4):
        c.post(
            "/app/login",
            json={"username": "admin", "password": "pw"},
            headers=bundle.xff_headers(ip_bf),
        )

    assert c.get("/dashboard").status_code == 200
    stats = c.get("/api/stats").json()
    assert stats["total_requests"] == 8
    assert stats["category_counts"].get("SQL_INJECTION", 0) >= 2
    assert stats["category_counts"].get("BRUTE_FORCE", 0) >= 1
    flagged = c.get("/api/flagged-ips").json()["flagged_ips"]
    assert any(f["source_ip"] == ip_bf for f in flagged)


# =============================================================================
# F3.5 — Grafana Provisioning & Dashboard Artifacts (6 tests)
# =============================================================================


def test_t1_f3_5_01_provisioning_and_compose_files_exist_and_parse() -> None:
    """T1-F3.5-01: Prometheus, Grafana provisioning, dashboard JSON, and compose parse cleanly."""
    yaml_files = [
        h.REPO_ROOT / "prometheus" / "prometheus.yml",
        h.REPO_ROOT / "grafana" / "provisioning" / "datasources" / "prometheus.yml",
        h.REPO_ROOT / "grafana" / "provisioning" / "dashboards" / "dashboards.yml",
        h.REPO_ROOT / "docker-compose.yml",
    ]
    for yf in yaml_files:
        assert yf.exists(), f"Missing artifact: {yf}"
        parsed = yaml.safe_load(yf.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)

    dash_file = h.REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json"
    assert dash_file.exists(), f"Missing Grafana dashboard: {dash_file}"
    dash = json.loads(dash_file.read_text(encoding="utf-8"))
    assert isinstance(dash, dict)


def test_t1_f3_5_02_grafana_datasource_uid_and_type() -> None:
    """T1-F3.5-02: Datasource provisioning defines UID 'sentinelshield-prom' of type prometheus."""
    ds_path = h.REPO_ROOT / "grafana" / "provisioning" / "datasources" / "prometheus.yml"
    assert ds_path.exists()
    ds = yaml.safe_load(ds_path.read_text(encoding="utf-8"))
    datasources = ds.get("datasources", [])
    assert isinstance(datasources, list) and len(datasources) >= 1
    match = next((d for d in datasources if d.get("uid") == "sentinelshield-prom"), None)
    assert match is not None
    assert match.get("type") == "prometheus"
    assert match.get("url")


def test_t1_f3_5_03_dashboard_schema_version_and_datasource_uid_binding() -> None:
    """T1-F3.5-03: sentinelshield_waf.json uses schemaVersion==39 and UID sentinelshield-prom."""
    dash_path = h.REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json"
    dash = json.loads(dash_path.read_text(encoding="utf-8"))
    assert dash.get("schemaVersion") == 39
    panels = list(h.iter_grafana_panels(dash))
    assert len(panels) > 0

    for panel in panels:
        if "datasource" in panel and isinstance(panel["datasource"], dict):
            uid = panel["datasource"].get("uid")
            if uid is not None:
                assert uid == "sentinelshield-prom"
        for target in panel.get("targets", []) or []:
            if isinstance(target.get("datasource"), dict):
                uid = target["datasource"].get("uid")
                if uid is not None:
                    assert uid == "sentinelshield-prom"


def test_t1_f3_5_04_required_dashboard_panels_present() -> None:
    """T1-F3.5-04: Grafana panels cover attack counts, categories, trends, alerts, flagged IPs."""
    dash_path = h.REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json"
    dash = json.loads(dash_path.read_text(encoding="utf-8"))
    panels = list(h.iter_grafana_panels(dash))
    combined = " ".join(
        f"{p.get('title', '')} {' '.join(t.get('expr', '') for t in (p.get('targets') or []))}"
        for p in panels
    ).lower()
    assert "sentinelshield_requests_total" in combined or "sentinelshield_blocked_requests_total" in combined
    assert "category" in combined
    assert "flagged" in combined
    assert "alert" in combined


def test_t1_f3_5_05_strict_promql_metric_and_label_whitelist() -> None:
    """T1-F3.5-05: Every PromQL expression uses only contracted metrics and labels."""
    dash_path = h.REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json"
    dash = json.loads(dash_path.read_text(encoding="utf-8"))
    allowed_metrics = {
        "sentinelshield_requests_total",
        "sentinelshield_blocked_requests_total",
        "sentinelshield_alerts_total",
        "sentinelshield_rate_limit_blocks_total",
        "sentinelshield_ip_violations_total",
        "sentinelshield_flagged_ips_active",
        "sentinelshield_request_inspection_duration_seconds",
        "sentinelshield_request_inspection_duration_seconds_bucket",
        "sentinelshield_request_inspection_duration_seconds_count",
        "sentinelshield_request_inspection_duration_seconds_sum",
    }
    allowed_labels = {
        "decision",
        "classification",
        "category",
        "surface",
        "reason",
        "source_ip",
        "status",
        "severity",
        "le",
    }

    expr_count = 0
    for panel in h.iter_grafana_panels(dash):
        for target in panel.get("targets", []) or []:
            expr = target.get("expr")
            if not expr:
                continue
            expr_count += 1
            metrics, labels = h.extract_promql_metrics_and_labels(expr)
            assert metrics, f"No sentinelshield_* metric found in PromQL: {expr!r}"
            assert metrics.issubset(allowed_metrics), (
                f"Uncontracted metric(s) {metrics - allowed_metrics} in {expr!r}"
            )
            assert labels.issubset(allowed_labels), (
                f"Uncontracted label(s) {labels - allowed_labels} in {expr!r}"
            )
    assert expr_count > 0


def test_t1_f3_5_06_prometheus_and_compose_wiring() -> None:
    """T1-F3.5-06: prometheus.yml and docker-compose.yml wire app, prometheus, and grafana."""
    prom = yaml.safe_load((h.REPO_ROOT / "prometheus" / "prometheus.yml").read_text(encoding="utf-8"))
    compose = yaml.safe_load((h.REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))

    scrape_configs = prom.get("scrape_configs", [])
    assert len(scrape_configs) >= 1
    assert any(
        sc.get("metrics_path", "/metrics") == "/metrics" and sc.get("static_configs")
        for sc in scrape_configs
    )

    services = compose.get("services", {})
    svc_names = {k.lower() for k in services}
    assert any("prometheus" in s for s in svc_names)
    assert any("grafana" in s for s in svc_names)
    assert len(services) >= 3


# =============================================================================
# F4.1 — Local Test Application / Endpoints & Middleware (6 tests)
# =============================================================================


def test_t1_f4_1_01_app_serves_interactive_html_workbench_with_forms(
    e2e_client: Any,
) -> None:
    """T1-F4.1-01: GET /app serves interactive HTML workbench with forms for /app/* targets."""
    r = e2e_client.client.get("/app", headers=e2e_client.xff_headers())
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")
    html_text = r.text
    parser = _LinkAndFormParser()
    parser.feed(html_text)
    assert len(parser.forms) >= 1 or "<form" in html_text.lower()
    for target in ("/app/search", "/app/file", "/app/tools/ping", "/app/login", "/app/comment"):
        assert target in html_text


def test_t1_f4_1_02_normal_app_endpoints_return_200_safely(e2e_client: Any) -> None:
    """T1-F4.1-02: Benign requests to /app/search, /file, /files/{path}, /tools/ping return 200."""
    hdrs = e2e_client.xff_headers()
    r_search = e2e_client.client.get("/app/search", params={"q": "firewall"}, headers=hdrs)
    r_file = e2e_client.client.get("/app/file", params={"name": "sample.txt"}, headers=hdrs)
    r_files = e2e_client.client.get("/app/files/sample.txt", headers=hdrs)
    r_ping_g = e2e_client.client.get("/app/tools/ping", params={"host": "127.0.0.1"}, headers=hdrs)
    r_ping_p = e2e_client.client.post("/app/tools/ping", data={"host": "127.0.0.1"}, headers=hdrs)

    for r in (r_search, r_file, r_files, r_ping_g, r_ping_p):
        assert r.status_code == 200


def test_t1_f4_1_03_login_supports_json_and_form(e2e_client: Any) -> None:
    """T1-F4.1-03: POST /app/login accepts both application/json and form-urlencoded."""
    hdrs = e2e_client.xff_headers()
    r_json = e2e_client.client.post(
        "/app/login", json={"username": "student", "password": "lab"}, headers=hdrs
    )
    r_form = e2e_client.client.post(
        "/app/login", data={"username": "student", "password": "lab"}, headers=hdrs
    )
    assert r_json.status_code == 200
    assert r_form.status_code == 200


def test_t1_f4_1_04_comment_supports_json_and_form(e2e_client: Any) -> None:
    """T1-F4.1-04: POST /app/comment accepts both application/json and form-urlencoded."""
    hdrs = e2e_client.xff_headers()
    r_json = e2e_client.client.post(
        "/app/comment", json={"author": "alice", "comment": "hello"}, headers=hdrs
    )
    r_form = e2e_client.client.post(
        "/app/comment", data={"author": "alice", "comment": "hello"}, headers=hdrs
    )
    assert r_json.status_code == 200
    assert r_form.status_code == 200


def test_t1_f4_1_05_echo_supports_multiple_http_methods(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T1-F4.1-05: /app/echo handles GET, POST, PUT, DELETE and blocks malicious PUT."""
    c = e2e_client.client
    assert c.get("/app/echo", params={"msg": "hi"}, headers=e2e_client.xff_headers(ip_factory())).status_code == 200
    assert c.post("/app/echo", json={"k": "v"}, headers=e2e_client.xff_headers(ip_factory())).status_code == 200
    assert c.put("/app/echo", content=b"test", headers=e2e_client.xff_headers(ip_factory())).status_code == 200
    assert c.delete("/app/echo", headers=e2e_client.xff_headers(ip_factory())).status_code == 200

    r_bad = c.put(
        "/app/echo",
        content=b"<script>alert(1)</script>",
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r_bad.status_code == 403


def test_t1_f4_1_06_management_routes_bypass_waf_when_ip_flagged(
    make_client: Any,
) -> None:
    """T1-F4.1-06: Observability routes stay 200 even for a permanently banned IP."""
    bundle = make_client(
        rate_limit_max_requests=1,
        perm_ban_violation_threshold=1,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers()
    assert bundle.client.get("/app/search", params={"q": "first"}, headers=hdrs).status_code == 200
    assert bundle.client.get("/app/search", params={"q": "second"}, headers=hdrs).status_code == 429

    for route in (
        "/health",
        "/metrics",
        "/dashboard",
        "/api/stats",
        "/api/events",
        "/api/alerts",
        "/api/flagged-ips",
        "/api/rules",
        "/",
    ):
        r = bundle.client.get(route, headers=hdrs)
        assert r.status_code == 200, f"Observability route {route} returned {r.status_code}"


# =============================================================================
# F4.2 — Practical Work Documentation (6 tests)
# =============================================================================


def test_t1_f4_2_01_practical_guide_exists_and_has_required_sections() -> None:
    """T1-F4.2-01: docs/practical_guide.md exists with architecture, rules, logs, and 6-step sections."""
    guide = h.REPO_ROOT / "docs" / "practical_guide.md"
    assert guide.exists(), f"Missing {guide}"
    text = guide.read_text(encoding="utf-8")
    assert len(text.strip()) > 200
    low = text.lower()
    assert "architecture" in low
    assert "rule" in low
    assert "log" in low
    assert "step 1" in low and "step 6" in low


def test_t1_f4_2_02_practical_guide_architecture_pipeline_coverage() -> None:
    """T1-F4.2-02: practical_guide.md covers IP resolution, rate limiting, logging, dashboard, Grafana."""
    text = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8").lower()
    for term in ("rate", "jsonl", "sqlite", "/dashboard", "/metrics", "grafana"):
        assert term in text, f"practical_guide.md missing pipeline term {term!r}"


def test_t1_f4_2_03_practical_guide_five_categories_and_four_surfaces() -> None:
    """T1-F4.2-03: practical_guide.md documents all 5 attack categories and 4 surfaces."""
    text = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8").lower()
    for term in (
        "sql",
        "xss",
        "lfi",
        "traversal",
        "command",
        "url",
        "query",
        "header",
        "body",
    ):
        assert term in text, f"practical_guide.md missing category/surface term {term!r}"


def test_t1_f4_2_04_practical_guide_request_and_log_fields() -> None:
    """T1-F4.2-04: practical_guide.md explains structured security event fields."""
    text = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8")
    for field in (
        "timestamp",
        "source_ip",
        "detection_category",
        "decision",
        "classification",
        "matched_surface",
        "ip_status",
    ):
        assert field in text, f"practical_guide.md missing log field {field!r}"


def test_t1_f4_2_05_practical_guide_complete_six_step_workflow() -> None:
    """T1-F4.2-05: practical_guide.md contains Steps 1 through 6 in order."""
    text = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8")
    positions = []
    for step_num in range(1, 7):
        m = re.search(rf"\bStep\s+{step_num}\b", text, re.IGNORECASE)
        assert m is not None, f"Missing Step {step_num} in practical_guide.md"
        positions.append(m.start())
    assert positions == sorted(positions), "Steps 1-6 are not ordered ascending"


def test_t1_f4_2_06_documented_http_routes_resolve_on_live_app(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T1-F4.2-06: /app/*, /api/*, /dashboard, /metrics, /health routes in guide resolve on app."""
    text = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8")
    raw_routes = set(
        re.findall(
            r"(?:^|[\s`\"'(]|:\d+)(/(?:app(?:/[a-zA-Z0-9_.-]+){0,3}|api/[a-zA-Z0-9_-]+|dashboard|metrics|health))(?=$|[\s`\"'),?])",
            text,
            re.MULTILINE,
        )
    )
    illustrative_attack_paths = {
        "/app/admin",
        "/app/.env",
        "/app/wp-login.php",
        "/app/config.bak",
        "/app/config.ini",
        "/app/phpinfo.php",
        "/app/backup.zip",
        "/app/backup.tar.gz",
        "/app/debug",
        "/app/server-status",
        "/app/secret",
        "/app/phpmyadmin",
        "/app/console",
        "/app/robots.txt",
        "/app/swagger.json",
    }
    candidate_routes = {
        r
        for r in raw_routes
        if r not in illustrative_attack_paths
        and not r.startswith("/app/nonexistent")
        and not r.startswith("/app/probe")
    }
    assert candidate_routes, "No HTTP routes extracted from practical_guide.md"
    for route in sorted(candidate_routes):
        hdrs = e2e_client.xff_headers(ip_factory())
        if route in ("/app/login", "/app/comment"):
            r = e2e_client.client.post(
                route,
                json={"username": "u", "password": "p", "author": "a", "comment": "c"},
                headers=hdrs,
            )
        elif route == "/app/files":
            r = e2e_client.client.get("/app/files/sample.txt", headers=hdrs)
        elif route == "/app/tools":
            r = e2e_client.client.get("/app/tools/ping", headers=hdrs)
        else:
            r = e2e_client.client.get(route, headers=hdrs)
        assert r.status_code not in (404, 429), (
            f"Documented route {route} returned {r.status_code} on live app"
        )


# =============================================================================
# F5.2 — Grounded Student Practical Runner & Screenshots (6 tests)
# =============================================================================


def test_t1_f5_2_01_run_campaign_syntax_and_cli_help() -> None:
    """T1-F5.2-01: scripts/run_campaign.py compiles and --help exits 0."""
    script = h.REPO_ROOT / "scripts" / "run_campaign.py"
    assert script.exists(), f"Missing {script}"

    comp = subprocess.run(
        [sys.executable, "-m", "py_compile", str(script)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert comp.returncode == 0, comp.stderr

    hlp = subprocess.run(
        [sys.executable, str(script), "--help"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert hlp.returncode == 0, hlp.stderr
    assert "usage" in hlp.stdout.lower()


def test_t1_f5_2_02_isolated_campaign_execution_generates_artifacts(tmp_path: Path) -> None:
    """T1-F5.2-02: Executing scripts/run_campaign.py in isolated tmp_path succeeds without mutating docs/."""
    script = h.REPO_ROOT / "scripts" / "run_campaign.py"
    assert script.exists()

    before_artifacts = h.snapshot_directory_hashes(h.REPO_ROOT / "docs" / "artifacts")
    before_screens = h.snapshot_directory_hashes(h.REPO_ROOT / "docs" / "screenshots")

    help_out = subprocess.run(
        [sys.executable, str(script), "--help"],
        capture_output=True,
        text=True,
        timeout=15,
    ).stdout

    art_dir = tmp_path / "artifacts"
    scr_dir = tmp_path / "screenshots"
    data_dir = tmp_path / "data"
    log_dir = tmp_path / "logs"
    art_dir.mkdir(parents=True, exist_ok=True)
    scr_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    cmd = [sys.executable, str(script)]
    if "--artifacts-dir" in help_out:
        cmd.extend(["--artifacts-dir", str(art_dir)])
    elif "--output-dir" in help_out:
        cmd.extend(["--output-dir", str(art_dir)])
    if "--screenshots-dir" in help_out:
        cmd.extend(["--screenshots-dir", str(scr_dir)])
    if "--no-screenshots" in help_out:
        cmd.append("--no-screenshots")
    elif "--skip-screenshots" in help_out:
        cmd.append("--skip-screenshots")

    env = os.environ.copy()
    env["SENTINELSHIELD_DB_PATH"] = str(data_dir / "campaign.db")
    env["SENTINELSHIELD_LOG_PATH"] = str(log_dir / "campaign.jsonl")

    res = subprocess.run(
        cmd,
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert res.returncode == 0, f"run_campaign.py failed:\nSTDOUT:{res.stdout}\nSTDERR:{res.stderr}"

    after_artifacts = h.snapshot_directory_hashes(h.REPO_ROOT / "docs" / "artifacts")
    after_screens = h.snapshot_directory_hashes(h.REPO_ROOT / "docs" / "screenshots")
    assert before_artifacts == after_artifacts, "Isolated run mutated committed docs/artifacts/"
    assert before_screens == after_screens, "Isolated run mutated committed docs/screenshots/"

    produced_jsonl = list(tmp_path.rglob("*.jsonl"))
    produced_json = list(tmp_path.rglob("*.json"))
    assert len(produced_jsonl) >= 1, "Isolated campaign produced no .jsonl log"
    assert len(produced_json) >= 1, "Isolated campaign produced no .json summary"


def test_t1_f5_2_03_committed_artifacts_jsonl_and_summary_integrity() -> None:
    """T1-F5.2-03: docs/artifacts/ contains valid .jsonl and summary .json."""
    jsonl_files, json_files = h.discover_campaign_artifacts()
    assert len(jsonl_files) >= 1, "No .jsonl file in docs/artifacts/"
    assert len(json_files) >= 1, "No .json summary file in docs/artifacts/"

    events = h.read_jsonl_events(jsonl_files[0])
    assert len(events) > 0

    summary = h.load_primary_summary_json(json_files)
    assert h.extract_summary_int(summary, "total_requests", "total") == len(events)
    assert h.extract_summary_int(summary, "blocked_requests", "blocked") >= 1
    assert h.extract_summary_categories(summary)


def test_t1_f5_2_04_committed_screenshots_presence() -> None:
    """T1-F5.2-04: docs/screenshots/ contains multiple real PNG screenshots."""
    pngs = h.discover_screenshots()
    assert len(pngs) >= 2, f"Expected >=2 PNG screenshots in docs/screenshots/, found {len(pngs)}"


def test_t1_f5_2_05_screenshots_real_png_binary_and_visual_validity() -> None:
    """T1-F5.2-05: Every PNG in docs/screenshots/ passes Pillow decode, dimensions, and variance."""
    pngs = h.discover_screenshots()
    assert len(pngs) >= 1
    for png in pngs:
        h.validate_png_screenshot(png)


def test_t1_f5_2_06_summary_json_reconciles_with_raw_jsonl() -> None:
    """T1-F5.2-06: Summary JSON counts, categories, and flagged IPs reconcile with raw JSONL."""
    jsonl_files, json_files = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    summary = h.load_primary_summary_json(json_files)

    total = len(events)
    blocked = sum(1 for e in events if e["decision"] == "block")
    allowed = sum(1 for e in events if e["decision"] == "allow")

    assert h.extract_summary_int(summary, "total_requests", "total") == total
    assert h.extract_summary_int(summary, "blocked_requests", "blocked") == blocked
    assert h.extract_summary_int(summary, "allowed_requests", "allowed") == allowed

    sum_cats = h.extract_summary_categories(summary)
    for cat, count in sum_cats.items():
        if cat == "NONE":
            continue
        actual = sum(1 for e in events if e["detection_category"] == cat)
        assert count == actual, f"Category {cat} mismatch: summary={count}, jsonl={actual}"

    sum_flagged = set(h.extract_summary_flagged_ips(summary))
    jsonl_flagged = {e["source_ip"] for e in events if e.get("ip_status") != "clean"}
    assert sum_flagged == jsonl_flagged


# =============================================================================
# F5.3 — Completed Student Practical Journal (6 tests)
# =============================================================================


def test_t1_f5_3_01_practical_journal_required_sections() -> None:
    """T1-F5.3-01: docs/practical_journal.md contains purpose, tools, steps 1-6, observations, logs."""
    journal = h.REPO_ROOT / "docs" / "practical_journal.md"
    assert journal.exists(), f"Missing {journal}"
    low = journal.read_text(encoding="utf-8").lower()
    for term in ("purpose", "tool", "step 1", "step 6", "observation", "log"):
        assert term in low, f"practical_journal.md missing section/term {term!r}"


def test_t1_f5_3_02_practical_journal_six_step_alignment() -> None:
    """T1-F5.3-02: Steps 1-6 appear in ascending order in practical_journal.md."""
    text = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8")
    positions = []
    for n in range(1, 7):
        m = re.search(rf"\bStep\s+{n}\b", text, re.IGNORECASE)
        assert m is not None, f"Missing Step {n} in practical_journal.md"
        positions.append(m.start())
    assert positions == sorted(positions)


def test_t1_f5_3_03_practical_journal_screenshot_links_resolve_and_valid() -> None:
    """T1-F5.3-03: Markdown screenshot links in practical_journal.md resolve to valid PNGs."""
    journal_path = h.REPO_ROOT / "docs" / "practical_journal.md"
    text = journal_path.read_text(encoding="utf-8")
    imgs = re.findall(r"!\[([^\]]*)\]\(([^)]+)\)", text)
    assert len(imgs) >= 2, f"Expected >=2 screenshot embeds in practical_journal.md, got {len(imgs)}"
    for alt, rel in imgs:
        assert alt.strip(), "Empty image alt text in practical_journal.md"
        resolved = (journal_path.parent / rel).resolve()
        assert resolved.exists(), f"Broken screenshot link {rel!r} in practical_journal.md"
        h.validate_png_screenshot(resolved)


def test_t1_f5_3_04_practical_journal_verbatim_logs_grounded_in_artifacts() -> None:
    """T1-F5.3-04: Quoted event_ids or JSONL lines in practical_journal.md appear in docs/artifacts/*.jsonl."""
    text = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8")
    jsonl_files, _ = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    event_ids = {e["event_id"] for e in events}

    # Check quoted JSON objects in journal
    json_lines_found = 0
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}") and "event_id" in s:
            parsed = json.loads(s)
            json_lines_found += 1
            assert parsed["event_id"] in event_ids, (
                f"Journal log snippet event_id {parsed['event_id']} not found in artifacts JSONL"
            )

    # Also check any explicit event_id references
    cited_ids = set(re.findall(r'"event_id"\s*:\s*"([^"]+)"', text))
    assert json_lines_found > 0 or len(cited_ids) > 0, (
        "Expected grounded verbatim log snippet(s) with event_id in practical_journal.md"
    )
    assert cited_ids.issubset(event_ids)


def test_t1_f5_3_05_practical_journal_accurate_tools_inventory() -> None:
    """T1-F5.3-05: practical_journal.md documents actual project tools."""
    low = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8").lower()
    for tool in ("fastapi", "uvicorn", "sqlite", "prometheus", "grafana"):
        assert tool in low, f"practical_journal.md missing tool reference {tool!r}"


def test_t1_f5_3_06_practical_journal_numeric_observations_match_artifacts() -> None:
    """T1-F5.3-06: Summary counts and flagged IPs cited in practical_journal.md match artifacts."""
    text = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8")
    jsonl_files, json_files = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    summary = h.load_primary_summary_json(json_files)

    total = h.extract_summary_int(summary, "total_requests", "total")
    assert str(total) in text, f"Total request count {total} not cited in practical_journal.md"

    flagged = {e["source_ip"] for e in events if e.get("ip_status") != "clean"}
    for ip in flagged:
        assert ip in text, f"Flagged IP {ip} not cited in practical_journal.md"


# =============================================================================
# F5.4 — Completed Student Final Report (6 tests)
# =============================================================================


def test_t1_f5_4_01_final_report_required_sections() -> None:
    """T1-F5.4-01: docs/final_report.md covers all required assignment report topics."""
    report = h.REPO_ROOT / "docs" / "final_report.md"
    assert report.exists(), f"Missing {report}"
    low = report.read_text(encoding="utf-8").lower()
    for term in (
        "accuracy",
        "false positive",
        "false negative",
        "category",
        "flagged",
        "pattern",
        "improv",
    ):
        assert term in low, f"final_report.md missing required section/term {term!r}"


def test_t1_f5_4_02_final_report_total_requests_and_attacks_reconcile() -> None:
    """T1-F5.4-02: Reported total requests and attack totals reconcile with docs/artifacts/."""
    text = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8")
    jsonl_files, json_files = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    summary = h.load_primary_summary_json(json_files)

    total = h.extract_summary_int(summary, "total_requests", "total")
    blocked = h.extract_summary_int(summary, "blocked_requests", "blocked")
    assert len(events) == total
    assert str(total) in text, f"Total requests {total} missing from final_report.md"
    assert str(blocked) in text, f"Blocked/attack count {blocked} missing from final_report.md"


def test_t1_f5_4_03_final_report_accuracy_fp_fn_reconcile() -> None:
    """T1-F5.4-03: Detection accuracy, FP, and FN reconcile with summary JSON."""
    text = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8")
    _, json_files = h.discover_campaign_artifacts()
    summary = h.load_primary_summary_json(json_files)

    acc = h.extract_summary_float(summary, "detection_accuracy", "accuracy", "accuracy_percent")
    if acc <= 1.0:
        acc *= 100.0
    fp = h.extract_summary_int(summary, "false_positives", "fp")
    fn = h.extract_summary_int(summary, "false_negatives", "fn")

    pct_matches = [float(m) for m in re.findall(r"(\d+(?:\.\d+)?)\s*%", text)]
    assert any(abs(p - acc) <= 0.15 for p in pct_matches), (
        f"Summary accuracy {acc:.2f}% not matched in final_report.md percentages {pct_matches}"
    )
    fp_pattern = (
        rf"(?:false[\s_-]*positive[s]?(?:\s*\(fp\))?[^\n0-9]{{0,30}}\b{fp}\b"
        rf"|\b{fp}\b[^\n0-9]{{0,20}}false[\s_-]*positive[s]?)"
    )
    fn_pattern = (
        rf"(?:false[\s_-]*negative[s]?(?:\s*\(fn\))?[^\n0-9]{{0,30}}\b{fn}\b"
        rf"|\b{fn}\b[^\n0-9]{{0,20}}false[\s_-]*negative[s]?)"
    )
    assert re.search(fp_pattern, text, re.IGNORECASE), (
        f"False positives count {fp} not matched near 'false positive' label in final_report.md"
    )
    assert re.search(fn_pattern, text, re.IGNORECASE), (
        f"False negatives count {fn} not matched near 'false negative' label in final_report.md"
    )


def test_t1_f5_4_04_final_report_category_distribution_reconciles() -> None:
    """T1-F5.4-04: Category counts reported in final_report.md match summary JSON / JSONL."""
    text = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8")
    _, json_files = h.discover_campaign_artifacts()
    summary = h.load_primary_summary_json(json_files)
    cats = h.extract_summary_categories(summary)

    for cat, count in cats.items():
        if cat == "NONE" or count == 0:
            continue
        assert cat in text, f"Category {cat} missing from final_report.md"
        assert str(count) in text, f"Count {count} for {cat} missing from final_report.md"


def test_t1_f5_4_05_final_report_flagged_ips_reconcile() -> None:
    """T1-F5.4-05: Repeatedly flagged IPs in final_report.md match docs/artifacts/."""
    text = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8")
    jsonl_files, json_files = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    summary = h.load_primary_summary_json(json_files)

    expected_ips = set(h.extract_summary_flagged_ips(summary))
    jsonl_flagged = {e["source_ip"] for e in events if e.get("ip_status") != "clean"}
    assert expected_ips == jsonl_flagged and len(expected_ips) >= 1
    for ip in expected_ips:
        assert ip in text, f"Flagged IP {ip} missing from final_report.md"


def test_t1_f5_4_06_final_report_grounded_patterns_and_improvements() -> None:
    """T1-F5.4-06: Observed patterns and rule improvement suggestions cite concrete behaviors."""
    text = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8").lower()
    assert any(
        term in text for term in ("encoding", "obfuscat", "rate", "threshold", "brute", "scan")
    )
    assert any(
        cat.lower() in text
        for cat in (
            "sql_injection",
            "xss",
            "lfi",
            "directory_traversal",
            "command_injection",
            "sql injection",
        )
    )
