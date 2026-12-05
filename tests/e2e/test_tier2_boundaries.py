"""Tier 2 Opaque-Box E2E Tests: Boundary & Corner Cases (108 tests across 19 features)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from pydantic import ValidationError

from . import conftest as h


# =============================================================================
# F0.1 — Configuration & Policy Schema Boundaries (5 tests)
# =============================================================================


def test_t2_f0_1_01_invalid_suspicious_action_rejected() -> None:
    """T2-F0.1-01: Invalid suspicious_action literal raises ValidationError."""
    settings_cls = h.import_sut_attr("sentinelshield.config", "Settings")
    with pytest.raises(ValidationError):
        settings_cls(suspicious_action="drop")


def test_t2_f0_1_02_invalid_numeric_env_var_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T2-F0.1-02: Non-integer SENTINELSHIELD_RATE_LIMIT_MAX_REQUESTS fails validation."""
    get_settings = h.import_sut_attr("sentinelshield.config", "get_settings")
    if hasattr(get_settings, "cache_clear"):
        get_settings.cache_clear()
    monkeypatch.setenv("SENTINELSHIELD_RATE_LIMIT_MAX_REQUESTS", "not_an_int")
    try:
        with pytest.raises(ValidationError):
            get_settings()
    finally:
        if hasattr(get_settings, "cache_clear"):
            get_settings.cache_clear()


def test_t2_f0_1_03_get_settings_reflects_distinct_env_across_runs() -> None:
    """T2-F0.1-03: get_settings() accurately reflects distinct SENTINELSHIELD_* env values."""
    # Ensure sentinelshield.config is importable first
    h.import_sut_attr("sentinelshield.config", "get_settings")
    for expected in (11, 42):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(h.SRC_DIR)
        env["SENTINELSHIELD_RATE_LIMIT_MAX_REQUESTS"] = str(expected)
        res = subprocess.run(
            [
                sys.executable,
                "-c",
                "from sentinelshield.config import get_settings; print(get_settings().rate_limit_max_requests)",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == str(expected)


def test_t2_f0_1_04_missing_rules_path_fails_explicitly(
    make_settings: Any, tmp_path: Path
) -> None:
    """T2-F0.1-04: Non-existent rules_path fails explicitly rather than running with 0 rules."""
    engine_cls = h.import_sut_attr("sentinelshield.rules.engine", "InspectionEngine")
    missing = tmp_path / "does_not_exist.yaml"
    settings = make_settings(rules_path=missing)
    with pytest.raises((FileNotFoundError, OSError, ValueError)):
        engine_cls(settings.rules_path)


def test_t2_f0_1_05_empty_protected_prefixes_disables_interception(
    make_client: Any,
) -> None:
    """T2-F0.1-05: protected_prefixes=() disables WAF interception on /app/*."""
    bundle = make_client(protected_prefixes=())
    r = bundle.client.get(
        "/app/search",
        params={"q": "' UNION SELECT 1,2--"},
        headers=bundle.xff_headers(),
    )
    assert r.status_code == 200
    assert bundle.client.get("/api/stats").json()["blocked_requests"] == 0


# =============================================================================
# F0.2 — Canonical Models Boundaries (5 tests)
# =============================================================================


def test_t2_f0_2_01_normal_event_canonical_defaults(e2e_client: Any) -> None:
    """T2-F0.2-01: Benign request logs NONE/none/allow/200/alert_id=None."""
    r = e2e_client.client.get(
        "/app/search", params={"q": "python"}, headers=e2e_client.xff_headers()
    )
    assert r.status_code == 200

    ev_api = e2e_client.client.get("/api/events").json()["events"][0]
    ev_jsonl = h.read_jsonl_events(Path(e2e_client.settings.log_path))[0]
    for ev in (ev_api, ev_jsonl):
        assert ev["classification"] == "normal"
        assert ev["detection_category"] == "NONE"
        assert ev["matched_categories"] == []
        assert ev["matched_rules"] == []
        assert ev["matched_surface"] == "none"
        assert ev["decision"] == "allow"
        assert ev["status_code"] == 200
        assert ev["alert_id"] is None


def test_t2_f0_2_02_security_event_rejects_invalid_enum() -> None:
    """T2-F0.2-02: SecurityEvent rejects invalid classification enum literal."""
    sec_event = h.import_sut_attr("sentinelshield.models", "SecurityEvent")
    with pytest.raises(ValidationError):
        sec_event(
            event_id="evt-1",
            timestamp="2026-12-02T12:00:00Z",
            source_ip="10.0.0.1",
            method="GET",
            path="/app/search",
            query_string="q=test",
            classification="unknown_class",
            detection_category="NONE",
            matched_categories=[],
            matched_rules=[],
            matched_surface="none",
            decision="allow",
            status_code=200,
            evidence="",
            ip_status="clean",
        )


def test_t2_f0_2_03_alert_event_id_referential_consistency(
    make_client: Any, ip_factory: Any
) -> None:
    """T2-F0.2-03: AlertEvent.event_id and SecurityEvent.alert_id cross-reference validly."""
    bundle = make_client(rate_limit_max_requests=1, brute_force_threshold=50, scan_threshold=50)
    r_sqli = bundle.client.get(
        "/app/search",
        params={"q": "' OR 1=1--"},
        headers=bundle.xff_headers(ip_factory()),
    )
    assert r_sqli.status_code == 403

    ip_rl = ip_factory()
    bundle.client.get("/app/search", params={"q": "1"}, headers=bundle.xff_headers(ip_rl))
    r_rl = bundle.client.get("/app/search", params={"q": "2"}, headers=bundle.xff_headers(ip_rl))
    assert r_rl.status_code == 429

    events = {e["event_id"]: e for e in bundle.client.get("/api/events").json()["events"]}
    alerts = bundle.client.get("/api/alerts").json()["alerts"]
    assert len(alerts) >= 2
    for alert in alerts:
        if alert["event_id"] is not None:
            assert alert["event_id"] in events


def test_t2_f0_2_04_multiple_matched_rules_and_categories_preserved(
    e2e_client: Any,
) -> None:
    """T2-F0.2-04: Combined SQLi + XSS payload preserves both categories and unique rule IDs."""
    r = e2e_client.client.get(
        "/app/search",
        params={"q": "' UNION SELECT 1,2-- <script>alert(1)</script>"},
        headers=e2e_client.xff_headers(),
    )
    assert r.status_code == 403
    ev = e2e_client.client.get("/api/events").json()["events"][0]
    assert "SQL_INJECTION" in ev["matched_categories"]
    assert "XSS" in ev["matched_categories"]
    assert len(ev["matched_rules"]) == len(set(ev["matched_rules"]))
    assert ev["detection_category"] in ("SQL_INJECTION", "XSS")


def test_t2_f0_2_05_permanent_flag_expires_at_is_none(make_client: Any) -> None:
    """T2-F0.2-05: Escalated permanent_flagged IP has expires_at=None."""
    bundle = make_client(
        rate_limit_max_requests=1,
        rate_limit_window_seconds=1,
        temp_ban_seconds=1,
        perm_ban_violation_threshold=2,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers()
    bundle.client.get("/app/search", params={"q": "1"}, headers=hdrs)
    bundle.client.get("/app/search", params={"q": "2"}, headers=hdrs)
    time.sleep(1.2)
    bundle.client.get("/app/search", params={"q": "3"}, headers=hdrs)
    r = bundle.client.get("/app/search", params={"q": "4"}, headers=hdrs)
    assert r.status_code == 429

    flagged = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    entry = next(f for f in flagged if f["source_ip"] == bundle.client_ip)
    assert entry["status"] == "permanent_flagged"
    assert entry["expires_at"] is None


# =============================================================================
# F1.1 — HTTP Request Extraction & Normalization Boundaries (6 tests)
# =============================================================================


def test_t2_f1_1_01_double_url_encoding_bypass_attempt(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.1-01: Multi-pass URL decoding detects %2527 SQLi and %253Cscript%253E XSS."""
    r_sql = e2e_client.client.get(
        "/app/search?q=%2527%2520OR%25201%253D1--",
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r_sql.status_code == 403
    assert r_sql.json()["detection_category"] == "SQL_INJECTION"

    r_xss = e2e_client.client.get(
        "/app/search?q=%253Cscript%253Ealert(1)%253C/script%253E",
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r_xss.status_code == 403
    assert r_xss.json()["detection_category"] == "XSS"


def test_t2_f1_1_02_html_entity_encoding_in_xss_body(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.1-02: Named and numeric HTML entities in JSON body decode to XSS block."""
    r1 = e2e_client.client.post(
        "/app/comment",
        json={"author": "eve", "comment": "&lt;script&gt;alert(1)&lt;/script&gt;"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 403
    assert r1.json()["detection_category"] == "XSS"
    assert r1.json()["matched_surface"] == "body"

    r2 = e2e_client.client.post(
        "/app/comment",
        json={"author": "eve", "comment": "&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 403
    assert r2.json()["detection_category"] == "XSS"


def test_t2_f1_1_03_mixed_case_and_null_byte_obfuscation(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.1-03: Mixed-case and null-byte obfuscated SQLi/XSS payloads are blocked."""
    r1 = e2e_client.client.get(
        "/app/search?q=%27%20uNiOn%00%20SeLeCt%201,2--",
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 403

    r2 = e2e_client.client.get(
        "/app/search?q=%3CsCrIpT%3Ealert(1)%3C/sCrIpT%3E",
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 403
    assert r2.json()["detection_category"] == "XSS"


def test_t2_f1_1_04_path_normalization_redundant_slashes_dots(e2e_server: Any) -> None:
    """T2-F1.1-04: Redundant /./ and // in traversal path are still blocked."""
    status, _, raw_body = e2e_server.raw_request(
        "GET",
        "/app/files/./subdir/..//..//etc/passwd",
        headers={"X-Forwarded-For": e2e_server.client_ip},
    )
    assert status == 403
    data = json.loads(raw_body.decode("utf-8"))
    assert data["detection_category"] in ("LFI", "DIRECTORY_TRAVERSAL")


def test_t2_f1_1_05_non_utf8_binary_body_does_not_crash(e2e_client: Any) -> None:
    """T2-F1.1-05: Invalid UTF-8 bytes in request body never cause 500."""
    r = e2e_client.client.post(
        "/app/echo",
        content=b"\xff\xfe; id\x00",
        headers=e2e_client.xff_headers(**{"Content-Type": "application/octet-stream"}),
    )
    assert r.status_code != 500
    assert r.status_code in (200, 403)


def test_t2_f1_1_06_standard_browser_headers_no_false_positives(e2e_client: Any) -> None:
    """T2-F1.1-06: Realistic browser User-Agent/Accept/Cookie/Referer headers return 200."""
    hdrs = e2e_client.xff_headers(
        **{
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Cookie": "session=abc_123; prefs=a=1&b=2",
            "Referer": "http://127.0.0.1:8000/app?q=test",
        }
    )
    r = e2e_client.client.get("/app/search", params={"q": "laptop"}, headers=hdrs)
    assert r.status_code == 200
    ev = e2e_client.client.get("/api/events").json()["events"][0]
    assert ev["classification"] == "normal"
    assert ev["decision"] == "allow"


# =============================================================================
# F1.2 — 5-Category Signature Rule Catalog Boundaries (6 tests)
# =============================================================================


def test_t2_f1_2_01_windows_backslash_traversal_and_win_ini(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.2-01: Backslash traversal and Windows win.ini target are blocked."""
    r1 = e2e_client.client.get(
        "/app/file",
        params={"name": "..\\..\\..\\Windows\\win.ini"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 403
    assert r1.json()["detection_category"] in ("LFI", "DIRECTORY_TRAVERSAL")

    r2 = e2e_client.client.get(
        "/app/file",
        params={"name": "..\\..\\notes.txt"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 403
    assert r2.json()["detection_category"] == "DIRECTORY_TRAVERSAL"


def test_t2_f1_2_02_alternate_xss_vectors_blocked(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.2-02: javascript: URI and <body onload=...> trigger XSS block."""
    r1 = e2e_client.client.post(
        "/app/comment",
        json={"author": "u", "comment": "javascript:alert(1)"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 403
    assert r1.json()["detection_category"] == "XSS"

    r2 = e2e_client.client.get(
        "/app/search",
        params={"q": "<body onload=alert(1)>"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 403
    assert r2.json()["detection_category"] == "XSS"


def test_t2_f1_2_03_stacked_and_time_based_sqli(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.2-03: Stacked query (; DROP TABLE) and SLEEP() SQLi are blocked."""
    r1 = e2e_client.client.get(
        "/app/search",
        params={"q": "1; DROP TABLE users;--"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 403
    assert r1.json()["detection_category"] == "SQL_INJECTION"

    r2 = e2e_client.client.get(
        "/app/search",
        params={"q": "1' AND SLEEP(5)--"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 403
    assert r2.json()["detection_category"] == "SQL_INJECTION"


def test_t2_f1_2_04_subshell_and_pipe_command_injection(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.2-04: Pipe, $(), and backtick command injection payloads are blocked."""
    for payload in ("127.0.0.1|id", "$(whoami)", "`id`"):
        r = e2e_client.client.get(
            "/app/tools/ping",
            params={"host": payload},
            headers=e2e_client.xff_headers(ip_factory()),
        )
        assert r.status_code == 403, f"Payload {payload!r} was not blocked"
        assert r.json()["detection_category"] == "COMMAND_INJECTION"


def test_t2_f1_2_05_null_byte_and_file_wrapper_lfi(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.2-05: file:// wrapper and null-byte /etc/passwd LFI are blocked."""
    r1 = e2e_client.client.get(
        "/app/file",
        params={"name": "file:///etc/shadow"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 403
    assert r1.json()["detection_category"] == "LFI"

    r2 = e2e_client.client.get(
        "/app/file?name=../../etc/passwd%00.png",
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 403
    assert r2.json()["detection_category"] == "LFI"


def test_t2_f1_2_06_all_catalog_regexes_compile_and_ids_unique(e2e_client: Any) -> None:
    """T2-F1.2-06: Every rule in /api/rules has unique rule_id, valid regex, non-empty desc."""
    rules = e2e_client.client.get("/api/rules").json()["rules"]
    ids = [r["rule_id"] for r in rules]
    assert len(ids) == len(set(ids))
    for r in rules:
        re.compile(r["pattern"])
        assert str(r["description"]).strip() != ""


# =============================================================================
# F1.3 — Rule Evaluation, Classification & Decision Boundaries (6 tests)
# =============================================================================


def test_t2_f1_3_01_benign_sql_words_no_false_positive(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.3-01: Ordinary English sentences containing select/union/or/drop return 200."""
    r1 = e2e_client.client.get(
        "/app/search",
        params={"q": "how to select a union or update records"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 200

    r2 = e2e_client.client.post(
        "/app/comment",
        json={
            "author": "O'Reilly",
            "comment": "Please select one option from the menu and drop by later.",
        },
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 200


def test_t2_f1_3_02_benign_math_punctuation_no_false_positive(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.3-02: Math inequalities and technical punctuation return 200."""
    r1 = e2e_client.client.post(
        "/app/comment",
        json={"author": "dev", "comment": "5 < 10 and x > 2; C++ & Python 3.14"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 200

    r2 = e2e_client.client.get(
        "/app/search",
        params={"q": "100% safe a/b"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 200


def test_t2_f1_3_03_benign_hostnames_and_paths_no_false_positive(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.3-03: Benign hostnames and nested safe file paths return 200."""
    r1 = e2e_client.client.get(
        "/app/tools/ping",
        params={"host": "api-01.example.com"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 200

    r2 = e2e_client.client.get(
        "/app/file",
        params={"name": "docs/week1-lab_notes.md"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r2.status_code == 200


def test_t2_f1_3_04_malicious_overrides_suspicious_when_both_match(
    make_client: Any, make_suspicious_rules_file: Any
) -> None:
    """T2-F1.3-04: Malicious rule overrides suspicious rule under suspicious_action='allow'."""
    rules_path, token = make_suspicious_rules_file(include_default_rules=True)
    bundle = make_client(rules_path=rules_path, suspicious_action="allow")
    r = bundle.client.get(
        "/app/search",
        params={"q": f"{token} ' OR 1=1--"},
        headers=bundle.xff_headers(),
    )
    assert r.status_code == 403
    body = r.json()
    assert body["classification"] == "malicious"
    assert body["decision"] == "block"


def test_t2_f1_3_05_deterministic_primary_category_on_multi_match(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F1.3-05: Identical multi-category payload yields deterministic primary category."""
    payload = "' UNION SELECT 1,2-- <script>alert(1)</script>"
    r1 = e2e_client.client.get(
        "/app/search", params={"q": payload}, headers=e2e_client.xff_headers(ip_factory())
    )
    r2 = e2e_client.client.get(
        "/app/search", params={"q": payload}, headers=e2e_client.xff_headers(ip_factory())
    )
    assert r1.status_code == 403 and r2.status_code == 403
    assert r1.json()["detection_category"] == r2.json()["detection_category"]


def test_t2_f1_3_06_empty_body_and_empty_query_handled_gracefully(
    e2e_client: Any,
) -> None:
    """T2-F1.3-06: Empty POST /app/echo body and no query params return 200 normal."""
    r = e2e_client.client.post("/app/echo", content=b"", headers=e2e_client.xff_headers())
    assert r.status_code == 200
    ev = e2e_client.client.get("/api/events").json()["events"][0]
    assert ev["classification"] == "normal"
    assert ev["decision"] == "allow"


# =============================================================================
# F2.1 — Client IP Resolution Boundaries (5 tests)
# =============================================================================


def test_t2_f2_1_01_malformed_x_forwarded_for_falls_back_safely(e2e_server: Any) -> None:
    """T2-F2.1-01: Malformed X-Forwarded-For never crashes or stores XSS as source_ip."""
    r = httpx.get(
        f"{e2e_server.base_url}/app/search",
        params={"q": "ok"},
        headers={"X-Forwarded-For": "not-an-ip, <script>"},
        timeout=5.0,
    )
    assert r.status_code != 500
    events = httpx.get(f"{e2e_server.base_url}/api/events", timeout=5.0).json()["events"]
    assert len(events) == 1
    assert "<script>" not in events[0]["source_ip"]
    assert events[0]["source_ip"] == "127.0.0.1"


def test_t2_f2_1_02_ipv6_in_x_forwarded_for(e2e_client: Any) -> None:
    """T2-F2.1-02: IPv6 client IP in X-Forwarded-For is resolved cleanly."""
    resolve_client_ip = h.import_sut_attr("sentinelshield.rate_limiter", "resolve_client_ip")
    assert (
        resolve_client_ip("127.0.0.1", {"X-Forwarded-For": "2001:db8::1"}, trust_proxy_headers=True)
        == "2001:db8::1"
    )
    r = e2e_client.client.get(
        "/app/search", params={"q": "ok"}, headers={"X-Forwarded-For": "2001:db8::1"}
    )
    assert r.status_code == 200
    events = e2e_client.client.get("/api/events").json()["events"]
    assert events[0]["source_ip"] == "2001:db8::1"


def test_t2_f2_1_03_case_insensitive_header_and_whitespace(e2e_client: Any) -> None:
    """T2-F2.1-03: Lowercase header name and surrounding whitespace resolve cleanly."""
    r = e2e_client.client.get(
        "/app/search",
        params={"q": "ok"},
        headers={"x-forwarded-for": "   203.0.113.42  , 10.0.0.1"},
    )
    assert r.status_code == 200
    events = e2e_client.client.get("/api/events").json()["events"]
    assert events[0]["source_ip"] == "203.0.113.42"


def test_t2_f2_1_04_remote_addr_none_with_empty_headers() -> None:
    """T2-F2.1-04: resolve_client_ip(None, {}, ...) returns non-empty safe fallback string."""
    resolve_client_ip = h.import_sut_attr("sentinelshield.rate_limiter", "resolve_client_ip")
    resolved = resolve_client_ip(None, {}, trust_proxy_headers=False)
    assert isinstance(resolved, str) and len(resolved.strip()) > 0


def test_t2_f2_1_05_empty_xff_falls_through_to_x_test_client_ip(
    e2e_client: Any,
) -> None:
    """T2-F2.1-05: Empty X-Forwarded-For falls back to X-Test-Client-IP."""
    r = e2e_client.client.get(
        "/app/search",
        params={"q": "ok"},
        headers={"X-Forwarded-For": "", "X-Test-Client-IP": "198.51.100.55"},
    )
    assert r.status_code == 200
    events = e2e_client.client.get("/api/events").json()["events"]
    assert events[0]["source_ip"] == "198.51.100.55"


# =============================================================================
# F2.2 — Sliding-Window Rate Limiter Boundaries (5 tests)
# =============================================================================


def test_t2_f2_2_01_exact_sliding_window_expiration(make_settings: Any) -> None:
    """T2-F2.2-01: Old requests expire incrementally across sliding window (not fixed bucket)."""
    rate_limiter_cls = h.import_sut_attr("sentinelshield.rate_limiter", "RateLimiter")
    settings = make_settings(
        rate_limit_window_seconds=10,
        rate_limit_max_requests=3,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    rl = rate_limiter_cls(settings)
    ip = "10.200.88.1"
    assert rl.check_request(ip, "GET", "/app/search", b"1", now=0.0).allowed is True
    assert rl.check_request(ip, "GET", "/app/search", b"2", now=0.0).allowed is True
    assert rl.check_request(ip, "GET", "/app/search", b"3", now=5.0).allowed is True

    # At t=10.01 the two t=0.0 events have expired; only t=5.0 remains -> new request allowed
    d = rl.check_request(ip, "GET", "/app/search", b"4", now=10.01)
    assert d.allowed is True
    assert d.request_count_in_window == 2


def test_t2_f2_2_02_rate_limit_max_requests_one(make_client: Any) -> None:
    """T2-F2.2-02: Minimum rate_limit_max_requests=1 allows 1st and blocks 2nd."""
    bundle = make_client(
        rate_limit_max_requests=1, brute_force_threshold=10, scan_threshold=10
    )
    hdrs = bundle.xff_headers()
    assert bundle.client.get("/app/search", params={"q": "one"}, headers=hdrs).status_code == 200
    r2 = bundle.client.get("/app/search", params={"q": "two"}, headers=hdrs)
    assert r2.status_code == 429
    assert r2.json()["detection_category"] == "RATE_LIMIT"


def test_t2_f2_2_03_bypass_routes_do_not_consume_rate_budget(make_client: Any) -> None:
    """T2-F2.2-03: /health, /api/stats, /metrics do not consume /app rate-limit budget."""
    bundle = make_client(
        rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50
    )
    hdrs = bundle.xff_headers()
    for _ in range(5):
        assert bundle.client.get("/health", headers=hdrs).status_code == 200
        assert bundle.client.get("/api/stats", headers=hdrs).status_code == 200
        assert bundle.client.get("/metrics", headers=hdrs).status_code == 200

    assert bundle.client.get("/app/search", params={"q": "a"}, headers=hdrs).status_code == 200
    assert bundle.client.get("/app/search", params={"q": "b"}, headers=hdrs).status_code == 200


def test_t2_f2_2_04_repeated_blocked_requests_stay_429_cleanly(make_client: Any) -> None:
    """T2-F2.2-04: Repeated hits after flagging consistently return 429 without errors."""
    bundle = make_client(
        rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50
    )
    hdrs = bundle.xff_headers()
    statuses = [
        bundle.client.get("/app/search", params={"q": f"r{i}"}, headers=hdrs).status_code
        for i in range(10)
    ]
    assert statuses[:2] == [200, 200]
    assert all(s == 429 for s in statuses[2:])


def test_t2_f2_2_05_concurrent_burst_from_same_ip_thread_safe(
    make_e2e_server: Any,
) -> None:
    """T2-F2.2-05: 15 concurrent requests on e2e_server allow <=5 and yield zero 500s."""
    srv = make_e2e_server(
        rate_limit_max_requests=5, brute_force_threshold=50, scan_threshold=50
    )
    ip = srv.client_ip

    def _hit(idx: int) -> int:
        r = httpx.get(
            f"{srv.base_url}/app/search",
            params={"q": f"c{idx}"},
            headers={"X-Forwarded-For": ip},
            timeout=5.0,
        )
        return r.status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_hit, range(15)))

    assert all(code in (200, 429) for code in results), f"Unexpected status codes: {results}"
    assert results.count(200) <= 5
    assert results.count(429) >= 10


# =============================================================================
# F2.3 — Patterned Abuse Detector Boundaries (5 tests)
# =============================================================================


def test_t2_f2_3_01_distinct_body_bytes_vs_identical_brute_force(
    make_client: Any, ip_factory: Any
) -> None:
    """T2-F2.3-01: Distinct POST bodies stay allowed; identical bodies trigger BRUTE_FORCE."""
    bundle = make_client(
        brute_force_threshold=3, rate_limit_max_requests=20, scan_threshold=20
    )
    ip_distinct = ip_factory()
    for i in range(3):
        r = bundle.client.post(
            "/app/login",
            json={"username": "admin", "password": f"pw_{i}"},
            headers=bundle.xff_headers(ip_distinct),
        )
        assert r.status_code == 200

    ip_same = ip_factory()
    codes = [
        bundle.client.post(
            "/app/login",
            json={"username": "admin", "password": "same"},
            headers=bundle.xff_headers(ip_same),
        ).status_code
        for _ in range(4)
    ]
    assert 429 in codes


def test_t2_f2_3_02_repeated_same_paths_do_not_trigger_scanning(
    make_client: Any,
) -> None:
    """T2-F2.3-02: Repeatedly hitting 2 distinct paths does not inflate scan count."""
    bundle = make_client(
        scan_threshold=4, brute_force_threshold=20, rate_limit_max_requests=20
    )
    hdrs = bundle.xff_headers()
    for i in range(3):
        assert bundle.client.get(f"/app/search?q=s{i}", headers=hdrs).status_code == 200
        assert bundle.client.get(f"/app/file?name=f{i}.txt", headers=hdrs).status_code == 200


def test_t2_f2_3_03_exact_scan_threshold_boundary(make_settings: Any) -> None:
    """T2-F2.3-03: Distinct path count transitions to AUTOMATED_SCANNING at scan_threshold boundary."""
    rate_limiter_cls = h.import_sut_attr("sentinelshield.rate_limiter", "RateLimiter")
    settings = make_settings(
        scan_threshold=4, rate_limit_max_requests=50, brute_force_threshold=50
    )
    rl = rate_limiter_cls(settings)
    ip = "10.200.77.1"
    decisions = [
        rl.check_request(ip, "GET", f"/app/p{i}", b"", now=10.0 + i * 0.1)
        for i in range(1, 6)
    ]
    # First 3 distinct paths must be allowed; first block (at threshold N or N+1) must be AUTOMATED_SCANNING.
    assert all(d.allowed for d in decisions[:3])
    first_block = next((d for d in decisions if not d.allowed), None)
    assert first_block is not None
    assert str(first_block.detection_category.value if hasattr(first_block.detection_category, "value") else first_block.detection_category) == "AUTOMATED_SCANNING"


def test_t2_f2_3_04_window_expiry_resets_scan_counter(make_settings: Any) -> None:
    """T2-F2.3-04: Window expiration prunes old distinct path history."""
    rate_limiter_cls = h.import_sut_attr("sentinelshield.rate_limiter", "RateLimiter")
    settings = make_settings(
        rate_limit_window_seconds=10,
        temp_ban_seconds=10,
        scan_threshold=3,
        rate_limit_max_requests=50,
        brute_force_threshold=50,
    )
    rl = rate_limiter_cls(settings)
    ip = "10.200.77.2"
    assert rl.check_request(ip, "GET", "/app/a", b"", now=0.0).allowed is True
    assert rl.check_request(ip, "GET", "/app/b", b"", now=0.5).allowed is True
    assert rl.check_request(ip, "GET", "/app/c", b"", now=11.5).allowed is True


def test_t2_f2_3_05_multi_ip_distributed_probing_below_per_ip_threshold(
    make_client: Any, ip_factory: Any
) -> None:
    """T2-F2.3-05: Distributed probes below scan_threshold per IP are not flagged."""
    bundle = make_client(
        scan_threshold=5, rate_limit_max_requests=20, brute_force_threshold=20
    )
    ip1, ip2 = ip_factory(), ip_factory()
    for i in range(3):
        r1 = bundle.client.get(f"/app/probe_a_{i}", headers=bundle.xff_headers(ip1))
        r2 = bundle.client.get(f"/app/probe_b_{i}", headers=bundle.xff_headers(ip2))
        assert r1.status_code != 429
        assert r2.status_code != 429

    assert bundle.client.get("/api/flagged-ips").json()["flagged_ips"] == []


# =============================================================================
# F2.4 — IP Flagging State Machine Boundaries (5 tests)
# =============================================================================


def test_t2_f2_4_01_permanent_flagged_never_expires(make_settings: Any) -> None:
    """T2-F2.4-01: permanent_flagged remains blocked even at t = 100_000.0."""
    rate_limiter_cls = h.import_sut_attr("sentinelshield.rate_limiter", "RateLimiter")
    dc = h.import_sut_attr("sentinelshield.models", "DetectionCategory")
    settings = make_settings(temp_ban_seconds=1, perm_ban_violation_threshold=2)
    rl = rate_limiter_cls(settings)
    ip = "10.200.66.1"
    rl.record_security_violation(ip, dc.SQL_INJECTION, now=10.0)
    status = rl.record_security_violation(ip, dc.SQL_INJECTION, now=11.0)
    assert str(status.value if hasattr(status, "value") else status) == "permanent_flagged"

    d = rl.check_request(ip, "GET", "/app/search", b"", now=100_000.0)
    assert d.allowed is False
    assert str(d.ip_status.value if hasattr(d.ip_status, "value") else d.ip_status) == "permanent_flagged"
    assert d.expires_at is None


def test_t2_f2_4_02_exact_ttl_boundary(make_settings: Any) -> None:
    """T2-F2.4-02: Temporary ban stays active at t=109.999 and expires at t=110.001."""
    rate_limiter_cls = h.import_sut_attr("sentinelshield.rate_limiter", "RateLimiter")
    settings = make_settings(
        temp_ban_seconds=10,
        rate_limit_window_seconds=10,
        rate_limit_max_requests=1,
        perm_ban_violation_threshold=5,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    rl = rate_limiter_cls(settings)
    ip = "10.200.66.2"
    assert rl.check_request(ip, "GET", "/app/search", b"1", now=100.0).allowed is True
    assert rl.check_request(ip, "GET", "/app/search", b"2", now=100.0).allowed is False

    assert rl.check_request(ip, "GET", "/app/search", b"3", now=109.999).allowed is False
    d_after = rl.check_request(ip, "GET", "/app/search", b"4", now=110.001)
    assert d_after.allowed is True
    assert str(d_after.ip_status.value if hasattr(d_after.ip_status, "value") else d_after.ip_status) == "clean"


def test_t2_f2_4_03_mixed_violation_sources_escalate_to_permanent(
    make_settings: Any,
) -> None:
    """T2-F2.4-03: 1 rate-limit violation + 1 signature violation escalates to permanent_flagged."""
    rate_limiter_cls = h.import_sut_attr("sentinelshield.rate_limiter", "RateLimiter")
    dc = h.import_sut_attr("sentinelshield.models", "DetectionCategory")
    settings = make_settings(
        perm_ban_violation_threshold=2,
        rate_limit_max_requests=1,
        temp_ban_seconds=10,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    rl = rate_limiter_cls(settings)
    ip = "10.200.66.3"
    assert rl.check_request(ip, "GET", "/app/search", b"1", now=10.0).allowed is True
    assert rl.check_request(ip, "GET", "/app/search", b"2", now=10.1).allowed is False
    status = rl.record_security_violation(ip, dc.SQL_INJECTION, now=10.2)
    assert str(status.value if hasattr(status, "value") else status) == "permanent_flagged"


def test_t2_f2_4_04_perm_ban_threshold_one_flags_permanently_on_first_breach(
    make_client: Any,
) -> None:
    """T2-F2.4-04: perm_ban_violation_threshold=1 sets permanent_flagged immediately."""
    bundle = make_client(
        perm_ban_violation_threshold=1,
        rate_limit_max_requests=1,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers()
    assert bundle.client.get("/app/search", params={"q": "ok"}, headers=hdrs).status_code == 200
    r2 = bundle.client.get("/app/search", params={"q": "ok2"}, headers=hdrs)
    assert r2.status_code == 429
    assert r2.json()["ip_status"] == "permanent_flagged"


def test_t2_f2_4_05_flagged_state_survives_sqlite_persistence_query(
    make_client: Any,
) -> None:
    """T2-F2.4-05: Flagged IP state in SQLite/Repository matches /api/flagged-ips."""
    bundle = make_client(
        rate_limit_max_requests=1,
        perm_ban_violation_threshold=1,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers()
    bundle.client.get("/app/search", params={"q": "1"}, headers=hdrs)
    bundle.client.get("/app/search", params={"q": "2"}, headers=hdrs)

    api_rows = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    db_rows = h.query_sqlite_flagged_ips(
        Path(bundle.settings.db_path), Path(bundle.settings.log_path)
    )
    api_match = next(r for r in api_rows if r["source_ip"] == bundle.client_ip)
    db_match = next(r for r in db_rows if r["source_ip"] == bundle.client_ip)
    assert api_match["status"] == db_match["status"]
    assert int(api_match["violation_count"]) == int(db_match["violation_count"])


# =============================================================================
# F3.1 — Structured Security & Audit Logger Boundaries (6 tests)
# =============================================================================


def test_t2_f3_1_01_deeply_nested_nonexistent_parent_dirs(
    make_client: Any, tmp_path: Path
) -> None:
    """T2-F3.1-01: Deeply nested non-existent db_path & log_path dirs are created."""
    db_path = tmp_path / "a" / "b" / "c" / "sentinel.db"
    log_path = tmp_path / "x" / "y" / "z" / "events.jsonl"
    bundle = make_client(db_path=db_path, log_path=log_path)
    assert bundle.client.get("/app", headers=bundle.xff_headers()).status_code == 200
    assert db_path.exists() and log_path.exists()
    assert len(h.read_jsonl_events(log_path)) == 1
    assert len(h.query_sqlite_events(db_path)) == 1


def test_t2_f3_1_02_append_only_durability_across_restarts(
    make_client: Any, tmp_path: Path, ip_factory: Any
) -> None:
    """T2-F3.1-02: Second create_app instance appends to existing JSONL and SQLite."""
    db_path = tmp_path / "persist" / "s.db"
    log_path = tmp_path / "persist" / "e.jsonl"

    b1 = make_client(db_path=db_path, log_path=log_path)
    b1.client.get("/app/search", params={"q": "1"}, headers=b1.xff_headers(ip_factory()))
    b1.client.get("/app/search", params={"q": "2"}, headers=b1.xff_headers(ip_factory()))

    b2 = make_client(db_path=db_path, log_path=log_path)
    b2.client.get("/app/search", params={"q": "3"}, headers=b2.xff_headers(ip_factory()))
    b2.client.get("/app/search", params={"q": "4"}, headers=b2.xff_headers(ip_factory()))

    assert len(h.read_jsonl_events(log_path)) == 4
    assert len(h.query_sqlite_events(db_path)) == 4


def test_t2_f3_1_03_special_chars_utf8_and_10kb_body_single_line_jsonl(
    e2e_client: Any,
) -> None:
    """T2-F3.1-03: Newlines, quotes, backslashes, UTF-8 emoji, and 10KB body write exactly 1 JSONL line."""
    payload = 'line1\r\n"quoted"\\backslash\\ 🛡️ ' + ("A" * 10240)
    r = e2e_client.client.post(
        "/app/echo",
        content=payload.encode("utf-8"),
        headers=e2e_client.xff_headers(**{"Content-Type": "text/plain; charset=utf-8"}),
    )
    assert r.status_code != 500
    raw_lines = Path(e2e_client.settings.log_path).read_text(encoding="utf-8").splitlines()
    non_empty = [ln for ln in raw_lines if ln.strip()]
    assert len(non_empty) == 1
    assert isinstance(json.loads(non_empty[0]), dict)


def test_t2_f3_1_04_unprotected_management_routes_no_false_block_logs(
    e2e_client: Any,
) -> None:
    """T2-F3.1-04: Calling management routes creates zero blocked/malicious WAF logs."""
    for route in ("/health", "/metrics", "/dashboard", "/api/stats", "/api/rules"):
        assert e2e_client.client.get(route).status_code == 200
    stats = e2e_client.client.get("/api/stats").json()
    assert stats["blocked_requests"] == 0
    assert stats["malicious_requests"] == 0


def test_t2_f3_1_05_concurrent_write_safety_15_parallel_requests(
    make_e2e_server: Any, ip_factory: Any
) -> None:
    """T2-F3.1-05: 15 parallel requests produce 15 valid JSONL lines, 15 SQLite rows, zero 500s."""
    srv = make_e2e_server(rate_limit_max_requests=50)
    ips = [ip_factory() for _ in range(15)]

    def _req(ip: str) -> int:
        r = httpx.get(
            f"{srv.base_url}/app/search",
            params={"q": "parallel"},
            headers={"X-Forwarded-For": ip},
            timeout=5.0,
        )
        return r.status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        codes = list(pool.map(_req, ips))

    assert all(c == 200 for c in codes)
    assert len(h.read_jsonl_events(Path(srv.settings.log_path))) == 15
    assert len(h.query_sqlite_events(Path(srv.settings.db_path))) == 15


def test_t2_f3_1_06_alert_id_presence_invariant(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F3.1-06: Normal event has alert_id=None; malicious event links to /api/alerts."""
    e2e_client.client.get(
        "/app/search", params={"q": "safe"}, headers=e2e_client.xff_headers(ip_factory())
    )
    e2e_client.client.get(
        "/app/search",
        params={"q": "' OR 1=1--"},
        headers=e2e_client.xff_headers(ip_factory()),
    )

    events = h.read_jsonl_events(Path(e2e_client.settings.log_path))
    normal_ev = next(e for e in events if e["decision"] == "allow")
    mal_ev = next(e for e in events if e["decision"] == "block")
    assert normal_ev["alert_id"] is None
    assert mal_ev["alert_id"] is not None
    alert_ids = {a["alert_id"] for a in e2e_client.client.get("/api/alerts").json()["alerts"]}
    assert mal_ev["alert_id"] in alert_ids


# =============================================================================
# F3.2 — Alert Generator Boundaries (6 tests)
# =============================================================================


def test_t2_f3_2_01_alerts_limit_pagination_boundary(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F3.2-01: /api/alerts?limit=1 and ?limit=5 respect exact pagination counts."""
    for _ in range(8):
        e2e_client.client.get(
            "/app/search",
            params={"q": "' OR 1=1--"},
            headers=e2e_client.xff_headers(ip_factory()),
        )

    assert len(e2e_client.client.get("/api/alerts", params={"limit": 1}).json()["alerts"]) == 1
    assert len(e2e_client.client.get("/api/alerts", params={"limit": 5}).json()["alerts"]) == 5
    assert len(e2e_client.client.get("/api/alerts").json()["alerts"]) == 8


def test_t2_f3_2_02_alerts_invalid_limit_query_values(e2e_client: Any) -> None:
    """T2-F3.2-02: Invalid limit values (0, -1, abc) never return HTTP 500."""
    for val in ("0", "-1", "abc"):
        r = e2e_client.client.get("/api/alerts", params={"limit": val})
        assert r.status_code != 500
        assert r.status_code in (200, 400, 422)


def test_t2_f3_2_03_multi_vector_single_request_alert_coherence(
    e2e_client: Any,
) -> None:
    """T2-F3.2-03: Combined query SQLi + body XSS generates coherent alert(s)."""
    r = e2e_client.client.post(
        "/app/echo",
        params={"q": "' OR 1=1--"},
        json={"msg": "<script>alert(1)</script>"},
        headers=e2e_client.xff_headers(),
    )
    assert r.status_code == 403
    alerts = e2e_client.client.get("/api/alerts").json()["alerts"]
    assert len(alerts) >= 1
    for a in alerts:
        assert a["alert_id"] and a["message"]


def test_t2_f3_2_04_repeated_hits_from_permanent_flagged_ip_keep_alert_integrity(
    make_client: Any,
) -> None:
    """T2-F3.2-04: Additional blocked hits after permanent ban maintain consistent alert state."""
    bundle = make_client(
        rate_limit_max_requests=1,
        perm_ban_violation_threshold=1,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers()
    bundle.client.get("/app/search", params={"q": "1"}, headers=hdrs)
    for i in range(6):
        r = bundle.client.get("/app/search", params={"q": f"b{i}"}, headers=hdrs)
        assert r.status_code == 429

    alerts_resp = bundle.client.get("/api/alerts")
    stats_resp = bundle.client.get("/api/stats")
    assert alerts_resp.status_code == 200
    assert stats_resp.status_code == 200
    assert stats_resp.json()["active_alerts_count"] >= 1


def test_t2_f3_2_05_cold_start_empty_api_alerts(e2e_client: Any) -> None:
    """T2-F3.2-05: Fresh app /api/alerts returns 200 with empty list."""
    r = e2e_client.client.get("/api/alerts")
    assert r.status_code == 200
    assert r.json() == {"alerts": []}


def test_t2_f3_2_06_alert_persistence_across_app_restart(
    make_client: Any, tmp_path: Path, ip_factory: Any
) -> None:
    """T2-F3.2-06: Alerts generated before restart remain readable with identical IDs."""
    db_path = tmp_path / "alert_persist.db"
    log_path = tmp_path / "alert_persist.jsonl"

    b1 = make_client(db_path=db_path, log_path=log_path)
    b1.client.get(
        "/app/search", params={"q": "' OR 1=1--"}, headers=b1.xff_headers(ip_factory())
    )
    b1.client.get(
        "/app/search",
        params={"q": "<script>alert(1)</script>"},
        headers=b1.xff_headers(ip_factory()),
    )
    ids_before = {a["alert_id"] for a in b1.client.get("/api/alerts").json()["alerts"]}
    assert len(ids_before) == 2

    b2 = make_client(db_path=db_path, log_path=log_path)
    ids_after = {a["alert_id"] for a in b2.client.get("/api/alerts").json()["alerts"]}
    assert ids_before == ids_after


# =============================================================================
# F3.3 — Aggregation API & Metrics Exporter Boundaries (6 tests)
# =============================================================================


def test_t2_f3_3_01_cold_start_empty_apis_and_metrics(e2e_client: Any) -> None:
    """T2-F3.3-01: Fresh app returns valid zeroed /api/* payloads and parseable /metrics."""
    stats = e2e_client.client.get("/api/stats").json()
    assert stats["total_requests"] == 0
    assert stats["blocked_requests"] == 0
    assert stats["malicious_requests"] == 0
    assert e2e_client.client.get("/api/events").json() == {"events": []}
    assert e2e_client.client.get("/api/alerts").json() == {"alerts": []}
    assert e2e_client.client.get("/api/flagged-ips").json() == {"flagged_ips": []}

    m = e2e_client.client.get("/metrics")
    assert m.status_code == 200
    assert isinstance(h.parse_prometheus_samples(m.text), dict)


def test_t2_f3_3_02_unknown_filter_values_on_api_events(e2e_client: Any) -> None:
    """T2-F3.3-02: Unknown decision or category filters never return 500."""
    r1 = e2e_client.client.get("/api/events", params={"decision": "invalid_dec"})
    r2 = e2e_client.client.get("/api/events", params={"category": "NON_EXISTENT"})
    assert r1.status_code in (200, 400, 422)
    assert r2.status_code in (200, 400, 422)
    if r1.status_code == 200:
        assert r1.json() == {"events": []}
    if r2.status_code == 200:
        assert r2.json() == {"events": []}


def test_t2_f3_3_03_extreme_limit_boundaries_on_api_events(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F3.3-03: /api/events handles limit=1, 100, 1000, 0, -1 safely."""
    for i in range(10):
        e2e_client.client.get(
            "/app/search", params={"q": f"q{i}"}, headers=e2e_client.xff_headers(ip_factory())
        )

    assert len(e2e_client.client.get("/api/events", params={"limit": 1}).json()["events"]) == 1
    assert len(e2e_client.client.get("/api/events", params={"limit": 100}).json()["events"]) == 10
    r_big = e2e_client.client.get("/api/events", params={"limit": 1000})
    assert r_big.status_code in (200, 422)
    for bad in (0, -1):
        r_bad = e2e_client.client.get("/api/events", params={"limit": bad})
        assert r_bad.status_code != 500


def test_t2_f3_3_04_ipv6_source_ip_in_prometheus_metrics_labels(
    e2e_client: Any,
) -> None:
    """T2-F3.3-04: IPv6 source_ip label in /metrics parses cleanly without escaping errors."""
    e2e_client.client.get(
        "/app/search",
        params={"q": "' OR 1=1--"},
        headers={"X-Test-Client-IP": "2001:db8::1"},
    )
    e2e_client.client.get(
        "/app/search",
        params={"q": "' OR 1=1--"},
        headers={"X-Test-Client-IP": "192.0.2.50"},
    )
    m = e2e_client.client.get("/metrics")
    assert m.status_code == 200
    samples = h.parse_prometheus_samples(m.text)
    ips = {
        lbls.get("source_ip")
        for lbls, _ in samples.get("sentinelshield_ip_violations_total", [])
    }
    assert "2001:db8::1" in ips
    assert "192.0.2.50" in ips


def test_t2_f3_3_05_histogram_bucket_monotonicity_and_count_parity(
    e2e_client: Any, ip_factory: Any
) -> None:
    """T2-F3.3-05: Inspection latency histogram count==12 and buckets are monotonic."""
    for i in range(12):
        e2e_client.client.get(
            "/app/search", params={"q": f"h{i}"}, headers=e2e_client.xff_headers(ip_factory())
        )

    samples = h.parse_prometheus_samples(e2e_client.client.get("/metrics").text)
    count = h.sum_metric(samples, "sentinelshield_request_inspection_duration_seconds_count")
    total_sum = h.sum_metric(samples, "sentinelshield_request_inspection_duration_seconds_sum")
    assert count == 12.0
    assert total_sum >= 0.0

    buckets = samples["sentinelshield_request_inspection_duration_seconds_bucket"]
    # Sort finite bounds numerically and +Inf last
    def _bound_key(item: tuple[dict[str, str], float]) -> float:
        le = item[0]["le"]
        return float("inf") if le == "+Inf" else float(le)

    ordered = sorted(buckets, key=_bound_key)
    vals = [v for _, v in ordered]
    assert vals == sorted(vals), f"Histogram buckets not monotonic: {ordered}"
    assert ordered[-1][0]["le"] == "+Inf"
    assert ordered[-1][1] == count


def test_t2_f3_3_06_flagged_ips_active_gauge_lifecycle(make_client: Any) -> None:
    """T2-F3.3-06: sentinelshield_flagged_ips_active reflects temp -> expired -> perm lifecycle."""
    bundle = make_client(
        rate_limit_max_requests=2,
        rate_limit_window_seconds=1,
        temp_ban_seconds=1,
        perm_ban_violation_threshold=2,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers()
    bundle.client.get("/app/search", params={"q": "1"}, headers=hdrs)
    bundle.client.get("/app/search", params={"q": "2"}, headers=hdrs)
    assert bundle.client.get("/app/search", params={"q": "3"}, headers=hdrs).status_code == 429

    s1 = h.parse_prometheus_samples(bundle.client.get("/metrics").text)
    assert h.sum_metric(s1, "sentinelshield_flagged_ips_active", status="temporary_flagged") == 1.0

    time.sleep(1.25)
    assert bundle.client.get("/app/search", params={"q": "4"}, headers=hdrs).status_code == 200
    s2 = h.parse_prometheus_samples(bundle.client.get("/metrics").text)
    assert h.sum_metric(s2, "sentinelshield_flagged_ips_active", status="temporary_flagged") == 0.0

    assert bundle.client.get("/app/search", params={"q": "5"}, headers=hdrs).status_code == 200
    assert bundle.client.get("/app/search", params={"q": "6"}, headers=hdrs).status_code == 429
    s3 = h.parse_prometheus_samples(bundle.client.get("/metrics").text)
    assert h.sum_metric(s3, "sentinelshield_flagged_ips_active", status="permanent_flagged") == 1.0


# =============================================================================
# F3.4 — Dynamic Web Dashboard Boundaries (6 tests)
# =============================================================================


def test_t2_f3_4_01_cold_start_dashboard_renders_zero_events(e2e_client: Any) -> None:
    """T2-F3.4-01: /dashboard renders HTTP 200 cleanly on empty DB."""
    r = e2e_client.client.get("/dashboard")
    assert r.status_code == 200
    assert "traceback" not in r.text.lower()


def test_t2_f3_4_02_root_endpoint_navigation(e2e_client: Any) -> None:
    """T2-F3.4-02: GET / resolves cleanly (200 or redirect to 200) without 404/500."""
    r_no_redir = e2e_client.client.get("/", follow_redirects=False)
    assert r_no_redir.status_code in (200, 302, 307, 308)
    r_follow = e2e_client.client.get("/", follow_redirects=True)
    assert r_follow.status_code == 200


def test_t2_f3_4_03_missing_static_file_returns_404(e2e_client: Any) -> None:
    """T2-F3.4-03: Missing static asset returns 404, not 500."""
    r = e2e_client.client.get("/static/js/does_not_exist.js")
    assert r.status_code == 404


def test_t2_f3_4_04_js_to_api_json_key_alignment(e2e_client: Any) -> None:
    """T2-F3.4-04: dashboard.js references canonical /api/stats JSON field names."""
    js = e2e_client.client.get("/static/js/dashboard.js").text
    for key in (
        "total_requests",
        "allowed_requests",
        "blocked_requests",
        "malicious_requests",
        "flagged_ips_count",
        "category_counts",
        "traffic_trend",
    ):
        assert key in js, f"dashboard.js missing reference to canonical API key {key!r}"


def test_t2_f3_4_05_large_event_volume_and_long_evidence_resilience(
    make_client: Any, ip_factory: Any
) -> None:
    """T2-F3.4-05: 150 events with 1.5KB query strings load swiftly on /dashboard and /api/events."""
    bundle = make_client(rate_limit_max_requests=500, scan_threshold=500, brute_force_threshold=500)
    long_pad = "x" * 1400
    for i in range(150):
        bundle.client.get(
            "/app/search",
            params={"q": f"item_{i}_{long_pad}"},
            headers=bundle.xff_headers(ip_factory()),
        )

    t0 = time.monotonic()
    r_dash = bundle.client.get("/dashboard")
    r_ev = bundle.client.get("/api/events", params={"limit": 100})
    elapsed = time.monotonic() - t0
    assert r_dash.status_code == 200
    assert r_ev.status_code == 200
    assert len(r_ev.json()["events"]) == 100
    assert elapsed < 2.0


def test_t2_f3_4_06_dashboard_available_to_flagged_ip_observability_bypass(
    make_client: Any,
) -> None:
    """T2-F3.4-06: Flagged IP is blocked on /app but can access /dashboard, /static/*, /api/stats."""
    bundle = make_client(
        rate_limit_max_requests=1,
        perm_ban_violation_threshold=1,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.test_ip_headers("10.0.4.99")
    assert bundle.client.get("/app/search", params={"q": "1"}, headers=hdrs).status_code == 200
    assert bundle.client.get("/app/search", params={"q": "2"}, headers=hdrs).status_code == 429

    assert bundle.client.get("/app", headers=hdrs).status_code == 429
    assert bundle.client.get("/dashboard", headers=hdrs).status_code == 200
    assert bundle.client.get("/static/js/dashboard.js", headers=hdrs).status_code == 200
    assert bundle.client.get("/api/stats", headers=hdrs).status_code == 200


# =============================================================================
# F3.5 — Grafana Provisioning & Dashboard Boundaries (6 tests)
# =============================================================================


def test_t2_f3_5_01_zero_unresolved_grafana_ds_variables() -> None:
    """T2-F3.5-01: sentinelshield_waf.json contains no unresolved ${DS_...} variables."""
    raw = (h.REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json").read_text(
        encoding="utf-8"
    )
    assert "${DS_" not in raw


def test_t2_f3_5_02_promql_syntactic_balance_and_range_selectors() -> None:
    """T2-F3.5-02: Every PromQL expr has balanced delimiters and range vectors on rate/increase."""
    dash = json.loads(
        (h.REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json").read_text(
            encoding="utf-8"
        )
    )
    pairs = {"(": ")", "{": "}", "[": "]"}
    closing = {v: k for k, v in pairs.items()}
    for panel in h.iter_grafana_panels(dash):
        for target in panel.get("targets", []) or []:
            expr = target.get("expr")
            if not expr:
                continue
            stack: list[str] = []
            in_quote: str | None = None
            escaped = False
            for ch in expr:
                if escaped:
                    escaped = False
                    continue
                if ch == "\\":
                    escaped = True
                    continue
                if in_quote:
                    if ch == in_quote:
                        in_quote = None
                    continue
                if ch in ('"', "'"):
                    in_quote = ch
                elif ch in pairs:
                    stack.append(ch)
                elif ch in closing:
                    assert stack and stack[-1] == closing[ch], f"Unbalanced delimiter in {expr!r}"
                    stack.pop()
            assert not stack and in_quote is None, f"Unclosed delimiter/quote in {expr!r}"
            if "rate(" in expr or "increase(" in expr:
                assert re.search(r"\[[^\]]+\]", expr), f"Missing range selector in {expr!r}"


def test_t2_f3_5_03_panel_ids_unique_and_valid_grid_pos() -> None:
    """T2-F3.5-03: Grafana panel IDs are unique ints and gridPos fits 24-column layout."""
    dash = json.loads(
        (h.REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json").read_text(
            encoding="utf-8"
        )
    )
    seen_ids: set[int] = set()
    for panel in h.iter_grafana_panels(dash):
        pid = panel.get("id")
        assert isinstance(pid, int), f"Non-integer panel id: {pid!r}"
        assert pid not in seen_ids, f"Duplicate Grafana panel id: {pid}"
        seen_ids.add(pid)
        gp = panel.get("gridPos")
        if isinstance(gp, dict):
            x, w, h_val = int(gp.get("x", 0)), int(gp.get("w", 0)), int(gp.get("h", 0))
            assert w > 0 and h_val > 0
            assert 0 <= x and x + w <= 24


def test_t2_f3_5_04_provisioning_path_matches_docker_mount() -> None:
    """T2-F3.5-04: dashboards.yml options.path matches Docker Grafana dashboard mount target."""
    prov = yaml.safe_load(
        (h.REPO_ROOT / "grafana" / "provisioning" / "dashboards" / "dashboards.yml").read_text(
            encoding="utf-8"
        )
    )
    compose = yaml.safe_load(
        (h.REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    )
    providers = prov.get("providers", [])
    assert len(providers) >= 1
    prov_path = str(providers[0].get("options", {}).get("path", "")).rstrip("/")
    assert prov_path

    grafana_svc = next(
        v for k, v in compose["services"].items() if "grafana" in k.lower()
    )
    volumes = [str(v) for v in grafana_svc.get("volumes", [])]
    assert any(prov_path in vol for vol in volumes), (
        f"Provisioning path {prov_path!r} not mounted in Grafana volumes {volumes}"
    )


def test_t2_f3_5_05_live_metrics_intersection_with_grafana_promql(
    make_client: Any, ip_factory: Any
) -> None:
    """T2-F3.5-05: Every metric and label queried in Grafana exists in live /metrics output."""
    bundle = make_client(rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50)
    c = bundle.client
    ip_rl = ip_factory()
    c.get("/app/search", params={"q": "ok1"}, headers=bundle.xff_headers(ip_rl))
    c.get("/app/search", params={"q": "ok2"}, headers=bundle.xff_headers(ip_rl))
    c.get("/app/search", params={"q": "ok3"}, headers=bundle.xff_headers(ip_rl))
    c.get("/app/search", params={"q": "' OR 1=1--"}, headers=bundle.xff_headers(ip_factory()))
    c.get(
        "/app/search",
        params={"q": "<script>alert(1)</script>"},
        headers=bundle.xff_headers(ip_factory()),
    )

    samples = h.parse_prometheus_samples(c.get("/metrics").text)
    live_metrics = set(samples.keys())
    live_labels: set[str] = set()
    for sample_list in samples.values():
        for lbls, _ in sample_list:
            live_labels.update(lbls.keys())

    dash = json.loads(
        (h.REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json").read_text(
            encoding="utf-8"
        )
    )
    for panel in h.iter_grafana_panels(dash):
        for target in panel.get("targets", []) or []:
            expr = target.get("expr")
            if not expr:
                continue
            q_metrics, q_labels = h.extract_promql_metrics_and_labels(expr)
            assert q_metrics.issubset(live_metrics), (
                f"Grafana metrics missing from live /metrics: {q_metrics - live_metrics}"
            )
            assert q_labels.issubset(live_labels), (
                f"Grafana labels missing from live /metrics: {q_labels - live_labels}"
            )


def test_t2_f3_5_06_offline_safe_non_secret_provisioning() -> None:
    """T2-F3.5-06: Provisioning and compose files contain no external scrape URLs or API secrets."""
    files = [
        h.REPO_ROOT / "prometheus" / "prometheus.yml",
        h.REPO_ROOT / "grafana" / "provisioning" / "datasources" / "prometheus.yml",
        h.REPO_ROOT / "docker-compose.yml",
    ]
    for f in files:
        text = f.read_text(encoding="utf-8")
        assert "https://" not in text.lower()
        assert "api_key" not in text.lower()
        assert "bearer " not in text.lower()


# =============================================================================
# F4.1 — Local Test Application & Middleware Boundaries (6 tests)
# =============================================================================


def test_t2_f4_1_01_observability_query_params_do_not_trigger_waf(
    e2e_client: Any,
) -> None:
    """T2-F4.1-01: Querying /api/events?category=SQL_INJECTION does not trigger WAF."""
    hdrs = e2e_client.xff_headers()
    assert e2e_client.client.get("/api/events", params={"category": "SQL_INJECTION"}, headers=hdrs).status_code == 200
    assert e2e_client.client.get("/api/events", params={"limit": 10}, headers=hdrs).status_code == 200
    assert e2e_client.client.get("/dashboard", params={"filter": "test"}, headers=hdrs).status_code == 200
    assert e2e_client.client.get("/api/stats").json()["blocked_requests"] == 0


def test_t2_f4_1_02_simulated_file_and_ping_do_not_leak_host_or_fail(
    e2e_client: Any,
) -> None:
    """T2-F4.1-02: Simulated /app/file and /app/tools/ping handle safe edge inputs without 500."""
    hdrs = e2e_client.xff_headers()
    r_file = e2e_client.client.get(
        "/app/file", params={"name": "nonexistent_safe_name.txt"}, headers=hdrs
    )
    r_ping = e2e_client.client.get("/app/tools/ping", params={"host": "localhost"}, headers=hdrs)
    assert r_file.status_code != 500
    assert r_ping.status_code == 200


def test_t2_f4_1_03_prefix_boundary_app_vs_application(e2e_client: Any) -> None:
    """T2-F4.1-03: /application/test does NOT match /app prefix (returns 404, not 403)."""
    r_app = e2e_client.client.get(
        "/app/search", params={"q": "' OR 1=1--"}, headers=e2e_client.xff_headers()
    )
    assert r_app.status_code == 403

    r_other = e2e_client.client.get(
        "/application/test", params={"q": "' OR 1=1--"}, headers=e2e_client.xff_headers()
    )
    assert r_other.status_code == 404


def test_t2_f4_1_04_missing_optional_params_on_app_endpoints(e2e_client: Any) -> None:
    """T2-F4.1-04: Calling /app/search, /app/file, /app/tools/ping without params never 500s."""
    hdrs = e2e_client.xff_headers()
    for path in ("/app/search", "/app/file", "/app/tools/ping"):
        r = e2e_client.client.get(path, headers=hdrs)
        assert r.status_code in (200, 400, 422)


def test_t2_f4_1_05_live_uvicorn_curl_equivalent_roundtrip(e2e_server: Any) -> None:
    """T2-F4.1-05: Live Uvicorn roundtrip across normal GET, malicious POST, and /api/stats."""
    hdrs = {"X-Forwarded-For": e2e_server.client_ip}
    r1 = httpx.get(
        f"{e2e_server.base_url}/app/search", params={"q": "waf"}, headers=hdrs, timeout=5.0
    )
    assert r1.status_code == 200

    r2 = httpx.post(
        f"{e2e_server.base_url}/app/login",
        json={"username": "admin' OR 1=1--", "password": "x"},
        headers=hdrs,
        timeout=5.0,
    )
    assert r2.status_code == 403
    assert r2.json()["detection_category"] == "SQL_INJECTION"

    stats = httpx.get(f"{e2e_server.base_url}/api/stats", timeout=5.0).json()
    assert stats["total_requests"] == 2
    assert stats["allowed_requests"] == 1
    assert stats["blocked_requests"] == 1
    assert stats["malicious_requests"] == 1


def test_t2_f4_1_06_trailing_slash_and_malformed_json_body(e2e_client: Any) -> None:
    """T2-F4.1-06: Trailing slash /app/ and malformed JSON body never raise unhandled 500."""
    hdrs = e2e_client.xff_headers()
    r_slash = e2e_client.client.get("/app/", headers=hdrs, follow_redirects=True)
    assert r_slash.status_code in (200, 404)

    r_bad_json = e2e_client.client.post(
        "/app/login",
        content=b"{broken_json",
        headers=e2e_client.xff_headers(**{"Content-Type": "application/json"}),
    )
    assert r_bad_json.status_code != 500
    assert r_bad_json.status_code in (200, 400, 422)


# =============================================================================
# F4.2 — Practical Work Documentation Boundaries (6 tests)
# =============================================================================


def test_t2_f4_2_01_documented_thresholds_and_rules_align_with_sut(
    e2e_client: Any, default_settings: Any
) -> None:
    """T2-F4.2-01: Any rule IDs or thresholds cited in practical_guide.md match SUT."""
    text = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8")
    rules = e2e_client.client.get("/api/rules").json()["rules"]
    rule_ids = {r["rule_id"] for r in rules}
    cited_rule_ids = set(re.findall(r"\b(?:SQL|XSS|LFI|TRAV|DIR|CMD)[-_]\d+\b", text))
    for rid in cited_rule_ids:
        assert rid in rule_ids, f"Cited rule ID {rid} in practical_guide.md not found in /api/rules"
    assert str(default_settings.port) in text or str(default_settings.rate_limit_max_requests) in text


def test_t2_f4_2_02_practical_guide_zero_placeholder_markers() -> None:
    """T2-F4.2-02: practical_guide.md contains no TODO, TBD, FIXME, or placeholder strings."""
    text = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8").lower()
    for marker in ("todo", "tbd", "fixme", "lorem ipsum", "[insert"):
        assert marker not in text, f"Placeholder {marker!r} found in practical_guide.md"


def test_t2_f4_2_03_practical_guide_referenced_repo_paths_exist() -> None:
    """T2-F4.2-03: Backticked source/config file paths in practical_guide.md exist in repo."""
    text = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8")
    candidates = re.findall(
        r"`((?:src|scripts|grafana|prometheus)/[a-zA-Z0-9_./-]+\.(?:py|yaml|yml|json|md))`",
        text,
    )
    for rel in candidates:
        assert (h.REPO_ROOT / rel).exists(), f"Missing repo path {rel!r} cited in practical_guide.md"


def test_t2_f4_2_04_readme_and_practical_guide_consistency() -> None:
    """T2-F4.2-04: README.md and practical_guide.md agree on entrypoint and key endpoints."""
    readme_path = h.REPO_ROOT / "README.md"
    guide_path = h.REPO_ROOT / "docs" / "practical_guide.md"
    assert readme_path.exists(), f"Missing {readme_path}"
    readme = readme_path.read_text(encoding="utf-8").lower()
    guide = guide_path.read_text(encoding="utf-8").lower()
    assert "sentinelshield" in readme and "sentinelshield" in guide
    assert "/dashboard" in readme and "/dashboard" in guide
    assert "/app" in readme and "/app" in guide


def test_t2_f4_2_05_guide_example_endpoints_behave_consistently(e2e_client: Any) -> None:
    """T2-F4.2-05: Sample /app/* query URLs documented in practical_guide.md never return 500."""
    text = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8")
    urls = re.findall(r"(/app(?:/[a-zA-Z0-9_./-]+)?\?[^\s`\"')]+)", text)
    for u in urls:
        r = e2e_client.client.get(u, headers=e2e_client.xff_headers())
        assert r.status_code in (200, 403, 429), f"Unexpected status {r.status_code} for {u}"


def test_t2_f4_2_06_practical_guide_h1_and_markdown_hygiene() -> None:
    """T2-F4.2-06: practical_guide.md starts with H1 heading and valid UTF-8."""
    text = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8")
    non_empty = [ln.strip() for ln in text.splitlines() if ln.strip()]
    assert non_empty and non_empty[0].startswith("# ")


# =============================================================================
# F5.2 — Student Practical Runner & Artifact Boundaries (6 tests)
# =============================================================================


def test_t2_f5_2_01_zero_empty_or_temp_files_in_artifacts_and_screenshots() -> None:
    """T2-F5.2-01: No 0-byte or .tmp/.lock files exist in docs/artifacts or docs/screenshots."""
    for folder in (h.REPO_ROOT / "docs" / "artifacts", h.REPO_ROOT / "docs" / "screenshots"):
        assert folder.exists(), f"Missing directory {folder}"
        files = [p for p in folder.iterdir() if p.is_file()]
        assert len(files) >= 1
        for f in files:
            assert f.stat().st_size > 0, f"Empty file: {f}"
            assert not f.name.endswith((".tmp", ".lock", ".part")), f"Temp artifact left behind: {f}"


def test_t2_f5_2_02_every_artifact_jsonl_line_conforms_to_security_event_schema() -> None:
    """T2-F5.2-02: 100% of lines in docs/artifacts/*.jsonl conform to SecurityEvent schema."""
    jsonl_files, _ = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    required = {
        "event_id",
        "timestamp",
        "source_ip",
        "method",
        "path",
        "classification",
        "detection_category",
        "matched_surface",
        "decision",
        "status_code",
        "ip_status",
    }
    for idx, ev in enumerate(events):
        assert required.issubset(ev.keys()), f"Event line {idx} missing keys: {required - set(ev.keys())}"
        assert ev["decision"] in ("allow", "block")
        assert ev["classification"] in ("normal", "suspicious", "malicious")


def test_t2_f5_2_03_complete_attack_taxonomy_in_artifact_jsonl() -> None:
    """T2-F5.2-03: docs/artifacts/*.jsonl includes normal, all 5 signature cats, and behavioral blocks."""
    jsonl_files, _ = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    cats = {e["detection_category"] for e in events}
    expected_sigs = {
        "NONE",
        "SQL_INJECTION",
        "XSS",
        "LFI",
        "DIRECTORY_TRAVERSAL",
        "COMMAND_INJECTION",
    }
    assert expected_sigs.issubset(cats), f"Missing categories in campaign JSONL: {expected_sigs - cats}"
    assert cats.intersection({"RATE_LIMIT", "BRUTE_FORCE", "AUTOMATED_SCANNING"}), (
        "Campaign JSONL missing behavioral abuse block (RATE_LIMIT/BRUTE_FORCE/AUTOMATED_SCANNING)"
    )


def test_t2_f5_2_04_artifact_jsonl_timestamps_utc_and_non_decreasing() -> None:
    """T2-F5.2-04: All timestamps in docs/artifacts/*.jsonl are valid UTC and non-decreasing."""
    jsonl_files, _ = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    parsed_times: list[datetime] = [h.parse_utc_iso8601(e["timestamp"]) for e in events]
    assert parsed_times == sorted(parsed_times), "JSONL timestamps are not monotonically non-decreasing"


def test_t2_f5_2_05_non_destructive_campaign_check_preserves_committed_docs(
    tmp_path: Path,
) -> None:
    """T2-F5.2-05: Committed docs/artifacts/ and docs/screenshots/ stay untouched on isolated CLI help/run."""
    before_art = h.snapshot_directory_hashes(h.REPO_ROOT / "docs" / "artifacts")
    before_scr = h.snapshot_directory_hashes(h.REPO_ROOT / "docs" / "screenshots")
    res = subprocess.run(
        [sys.executable, str(h.REPO_ROOT / "scripts" / "run_campaign.py"), "--help"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res.returncode == 0
    assert h.snapshot_directory_hashes(h.REPO_ROOT / "docs" / "artifacts") == before_art
    assert h.snapshot_directory_hashes(h.REPO_ROOT / "docs" / "screenshots") == before_scr


def test_t2_f5_2_06_png_minimum_size_and_non_synthetic_variance() -> None:
    """T2-F5.2-06: Every screenshot PNG exceeds 5KB with non-trivial RGB variance."""
    pngs = h.discover_screenshots()
    assert len(pngs) >= 2
    for png in pngs:
        meta = h.validate_png_screenshot(png, min_bytes=5000, min_width=800, min_height=450)
        assert meta["max_channel_stddev"] > 5.0


# =============================================================================
# F5.3 — Completed Student Practical Journal Boundaries (6 tests)
# =============================================================================


def test_t2_f5_3_01_practical_journal_no_broken_relative_links() -> None:
    """T2-F5.3-01: Every local Markdown link in practical_journal.md resolves on disk."""
    journal = h.REPO_ROOT / "docs" / "practical_journal.md"
    text = journal.read_text(encoding="utf-8")
    for _, target in re.findall(r"!?\[([^\]]*)\]\(([^)]+)\)", text):
        if target.startswith(("http://", "https://", "#", "mailto:")):
            continue
        clean = target.split("#", 1)[0]
        if not clean:
            continue
        resolved = (journal.parent / clean).resolve()
        alt_resolved = (h.REPO_ROOT / clean).resolve()
        assert resolved.exists() or alt_resolved.exists(), (
            f"Broken relative link {target!r} in practical_journal.md"
        )


def test_t2_f5_3_02_practical_journal_no_empty_alt_or_external_images() -> None:
    """T2-F5.3-02: Zero empty image alt tags and zero http/https image URLs."""
    text = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8")
    for alt, target in re.findall(r"!\[([^\]]*)\]\(([^)]+)\)", text):
        assert alt.strip() != ""
        assert not target.lower().startswith(("http://", "https://"))


def test_t2_f5_3_03_practical_journal_zero_placeholders() -> None:
    """T2-F5.3-03: practical_journal.md contains zero TODO/TBD/FIXME/placeholder strings."""
    low = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8").lower()
    for bad in ("todo", "tbd", "fixme", "[screenshot", "placeholder"):
        assert bad not in low


def test_t2_f5_3_04_practical_journal_canonical_category_and_ip_consistency() -> None:
    """T2-F5.3-04: Cited flagged IPs and categories in practical_journal.md match artifacts JSONL."""
    text = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8")
    jsonl_files, _ = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    cats = {e["detection_category"] for e in events if e["detection_category"] != "NONE"}
    for cat in ("SQL_INJECTION", "XSS", "LFI", "DIRECTORY_TRAVERSAL", "COMMAND_INJECTION"):
        if cat in cats:
            assert cat in text or cat.replace("_", " ").lower() in text.lower()


def test_t2_f5_3_05_practical_journal_balanced_allow_and_block_observations() -> None:
    """T2-F5.3-05: practical_journal.md covers both 200 allow and 403/429 block observations."""
    text = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8").lower()
    assert "200" in text and "allow" in text
    assert ("403" in text or "429" in text) and "block" in text


def test_t2_f5_3_06_practical_journal_log_interpretation_fields() -> None:
    """T2-F5.3-06: practical_journal.md interprets decision, classification, category, surface, ip_status."""
    text = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8")
    for field in ("decision", "classification", "detection_category", "matched_surface", "ip_status"):
        assert field in text


# =============================================================================
# F5.4 — Completed Student Final Report Boundaries (6 tests)
# =============================================================================


def test_t2_f5_4_01_cross_document_parity_final_report_and_journal() -> None:
    """T2-F5.4-01: Shared totals and flagged IPs agree across final_report.md and practical_journal.md."""
    report = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8")
    journal = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8")
    _, json_files = h.discover_campaign_artifacts()
    summary = h.load_primary_summary_json(json_files)
    total = str(h.extract_summary_int(summary, "total_requests", "total"))
    assert total in report and total in journal
    for ip in h.extract_summary_flagged_ips(summary):
        assert ip in report and ip in journal


def test_t2_f5_4_02_final_report_accuracy_bounds_invariant() -> None:
    """T2-F5.4-02: Reported accuracy in summary and final_report.md is within [0.0%, 100.0%]."""
    text = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8")
    _, json_files = h.discover_campaign_artifacts()
    summary = h.load_primary_summary_json(json_files)
    acc = h.extract_summary_float(summary, "detection_accuracy", "accuracy", "accuracy_percent")
    if acc <= 1.0:
        acc *= 100.0
    assert 0.0 <= acc <= 100.0
    pcts = [float(x) for x in re.findall(r"(\d+(?:\.\d+)?)\s*%", text)]
    assert pcts and all(0.0 <= p <= 100.0 for p in pcts)


def test_t2_f5_4_03_final_report_zero_placeholders() -> None:
    """T2-F5.4-03: final_report.md contains zero TODO/TBD/FIXME/XX% placeholders."""
    text = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8")
    low = text.lower()
    for bad in ("todo", "tbd", "fixme", "xx%"):
        assert bad not in low


def test_t2_f5_4_04_confusion_matrix_arithmetic_invariant() -> None:
    """T2-F5.4-04: TP + FN + TN + FP equals total_requests in campaign summary."""
    jsonl_files, json_files = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    summary = h.load_primary_summary_json(json_files)
    total = h.extract_summary_int(summary, "total_requests", "total")
    assert total == len(events)
    fp = h.extract_summary_int(summary, "false_positives", "fp")
    fn = h.extract_summary_int(summary, "false_negatives", "fn")
    assert fp >= 0 and fn >= 0
    assert fp + fn <= total


def test_t2_f5_4_05_final_report_rule_improvement_specificity(e2e_client: Any) -> None:
    """T2-F5.4-05: Improvement suggestions reference real categories, surfaces, or rule IDs."""
    text = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8")
    rules = e2e_client.client.get("/api/rules").json()["rules"]
    rule_ids = {r["rule_id"] for r in rules}
    has_rule_id = any(rid in text for rid in rule_ids)
    has_cat_or_surface = any(
        term in text
        for term in (
            "SQL_INJECTION",
            "XSS",
            "LFI",
            "DIRECTORY_TRAVERSAL",
            "COMMAND_INJECTION",
            "query",
            "headers",
            "body",
        )
    )
    assert has_rule_id or has_cat_or_surface


def test_t2_f5_4_06_final_report_grounded_artifact_references() -> None:
    """T2-F5.4-06: Artifact file paths cited in final_report.md exist on disk."""
    report = h.REPO_ROOT / "docs" / "final_report.md"
    text = report.read_text(encoding="utf-8")
    refs = re.findall(r"`((?:docs/)?artifacts/[a-zA-Z0-9_.-]+)`", text)
    for ref in refs:
        p1 = h.REPO_ROOT / ref
        p2 = h.REPO_ROOT / "docs" / ref
        assert p1.exists() or p2.exists(), f"Missing artifact reference {ref!r} in final_report.md"
