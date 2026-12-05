"""Tier 3 Opaque-Box E2E Tests: Cross-Feature Pairwise Combinations (22 tests)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from . import conftest as h


def test_e2e_t3_01_rate_limiter_and_signature_inspection_window_accounting(
    make_client: Any,
) -> None:
    """E2E-T3-01: Malicious 403 consumes rate-limit budget so next benign request gets 429."""
    bundle = make_client(
        rate_limit_max_requests=3, brute_force_threshold=50, scan_threshold=50
    )
    hdrs = bundle.xff_headers()
    assert bundle.client.get("/app/search", params={"q": "ok1"}, headers=hdrs).status_code == 200
    assert bundle.client.get("/app/search", params={"q": "ok2"}, headers=hdrs).status_code == 200
    assert (
        bundle.client.get("/app/search", params={"q": "' OR 1=1--"}, headers=hdrs).status_code
        == 403
    )

    r4 = bundle.client.get("/app/search", params={"q": "ok3"}, headers=hdrs)
    assert r4.status_code == 429
    assert r4.json()["detection_category"] == "RATE_LIMIT"


def test_e2e_t3_02_flagged_ip_gate_short_circuits_before_signature_inspection(
    make_client: Any,
) -> None:
    """E2E-T3-02: Flagged IP is blocked at rate-limiter gate (429) before SQLi inspection."""
    bundle = make_client(
        rate_limit_max_requests=1, brute_force_threshold=50, scan_threshold=50
    )
    hdrs = bundle.xff_headers()
    assert bundle.client.get("/app/search", params={"q": "ok"}, headers=hdrs).status_code == 200
    assert bundle.client.get("/app/search", params={"q": "ok2"}, headers=hdrs).status_code == 429

    r_sqli = bundle.client.get("/app/search", params={"q": "' OR 1=1--"}, headers=hdrs)
    assert r_sqli.status_code == 429
    data = r_sqli.json()
    assert data["detection_category"] == "RATE_LIMIT"
    assert data["matched_surface"] == "rate_limiter"


def test_e2e_t3_03_brute_force_triggers_alert_flagged_ip_and_prometheus_metrics(
    make_client: Any,
) -> None:
    """E2E-T3-03: Brute-force burst updates /api/alerts, /api/flagged-ips, and /metrics."""
    bundle = make_client(
        brute_force_threshold=5, rate_limit_max_requests=50, scan_threshold=50
    )
    hdrs = bundle.xff_headers()
    statuses = [
        bundle.client.post(
            "/app/login", json={"username": "admin", "password": "pw"}, headers=hdrs
        ).status_code
        for _ in range(6)
    ]
    assert 429 in statuses

    alerts = bundle.client.get("/api/alerts").json()["alerts"]
    assert any(a["category"] == "BRUTE_FORCE" for a in alerts)
    flagged = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    assert any(f["source_ip"] == bundle.client_ip for f in flagged)

    samples = h.parse_prometheus_samples(bundle.client.get("/metrics").text)
    assert h.sum_metric(samples, "sentinelshield_rate_limit_blocks_total") >= 1.0
    assert h.sum_metric(samples, "sentinelshield_alerts_total", category="BRUTE_FORCE") >= 1.0


def test_e2e_t3_04_multi_ip_isolation_under_permanent_ban(
    make_client: Any, ip_factory: Any
) -> None:
    """E2E-T3-04: Permanently banning IP A leaves IP B completely unaffected."""
    bundle = make_client(
        rate_limit_max_requests=2,
        perm_ban_violation_threshold=1,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    ip_a, ip_b = ip_factory(), ip_factory()
    for i in range(3):
        bundle.client.get("/app/search", params={"q": f"a{i}"}, headers=bundle.xff_headers(ip_a))

    assert (
        bundle.client.get("/app/search", params={"q": "x"}, headers=bundle.xff_headers(ip_a)).status_code
        == 429
    )
    assert (
        bundle.client.post(
            "/app/login",
            json={"username": "student", "password": "lab"},
            headers=bundle.xff_headers(ip_b),
        ).status_code
        == 200
    )

    flagged = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    flagged_ips = {f["source_ip"] for f in flagged}
    assert ip_a in flagged_ips and ip_b not in flagged_ips


def test_e2e_t3_05_four_way_consistency_jsonl_sqlite_stats_metrics(
    make_client: Any, ip_factory: Any
) -> None:
    """E2E-T3-05: 12 mixed requests reconcile 1:1 across JSONL, SQLite, /api/stats, and /metrics."""
    bundle = make_client(
        rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50
    )
    c = bundle.client
    # 4 normal
    for i in range(4):
        assert (
            c.get("/app/search", params={"q": f"ok{i}"}, headers=bundle.xff_headers(ip_factory())).status_code
            == 200
        )
    # 5 category attacks (distinct IPs)
    c.get("/app/search", params={"q": "' OR 1=1--"}, headers=bundle.xff_headers(ip_factory()))
    c.get(
        "/app/search",
        params={"q": "<script>alert(1)</script>"},
        headers=bundle.xff_headers(ip_factory()),
    )
    c.get("/app/file", params={"name": "/etc/passwd"}, headers=bundle.xff_headers(ip_factory()))
    c.get(
        "/app/file",
        params={"name": "../../../app/config.ini"},
        headers=bundle.xff_headers(ip_factory()),
    )
    c.get(
        "/app/tools/ping",
        params={"host": "127.0.0.1;whoami"},
        headers=bundle.xff_headers(ip_factory()),
    )
    # 3 requests on 1 IP (2 allowed + 1 rate-limit block)
    ip_rl = ip_factory()
    c.get("/app/search", params={"q": "r1"}, headers=bundle.xff_headers(ip_rl))
    c.get("/app/search", params={"q": "r2"}, headers=bundle.xff_headers(ip_rl))
    c.get("/app/search", params={"q": "r3"}, headers=bundle.xff_headers(ip_rl))

    jsonl = h.read_jsonl_events(Path(bundle.settings.log_path))
    sqlite_rows = h.query_sqlite_events(Path(bundle.settings.db_path))
    stats = c.get("/api/stats").json()
    samples = h.parse_prometheus_samples(c.get("/metrics").text)

    assert len(jsonl) == len(sqlite_rows) == stats["total_requests"] == 12
    blocked_jsonl = sum(1 for e in jsonl if e["decision"] == "block")
    assert blocked_jsonl == stats["blocked_requests"] == 6
    assert h.sum_metric(samples, "sentinelshield_requests_total") == 12.0
    assert h.sum_metric(samples, "sentinelshield_blocked_requests_total") == 6.0


def test_e2e_t3_06_suspicious_action_policy_vs_alerts_and_metrics(
    make_client: Any, make_suspicious_rules_file: Any
) -> None:
    """E2E-T3-06: suspicious_action='allow' vs 'block' aligns HTTP status, alerts, and /metrics."""
    rules_path, token = make_suspicious_rules_file(include_default_rules=True)

    b_allow = make_client(rules_path=rules_path, suspicious_action="allow")
    r_a = b_allow.client.get(
        "/app/search", params={"q": token}, headers=b_allow.xff_headers()
    )
    assert r_a.status_code == 200
    assert len(b_allow.client.get("/api/alerts").json()["alerts"]) == 1
    s_a = h.parse_prometheus_samples(b_allow.client.get("/metrics").text)
    assert (
        h.sum_metric(
            s_a, "sentinelshield_requests_total", decision="allow", classification="suspicious"
        )
        == 1.0
    )
    assert h.sum_metric(s_a, "sentinelshield_blocked_requests_total") == 0.0

    b_block = make_client(rules_path=rules_path, suspicious_action="block")
    r_b = b_block.client.get(
        "/app/search", params={"q": token}, headers=b_block.xff_headers()
    )
    assert r_b.status_code == 403
    assert len(b_block.client.get("/api/alerts").json()["alerts"]) == 1
    s_b = h.parse_prometheus_samples(b_block.client.get("/metrics").text)
    assert h.sum_metric(s_b, "sentinelshield_blocked_requests_total") == 1.0


def test_e2e_t3_07_trust_proxy_headers_vs_rate_limit_isolation(
    make_e2e_server: Any, ip_factory: Any
) -> None:
    """E2E-T3-07: Rotating X-Forwarded-For isolates IPs when trusted, shares socket IP when untrusted."""
    srv_trust = make_e2e_server(
        trust_proxy_headers=True, rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50
    )
    for _ in range(4):
        r = httpx.get(
            f"{srv_trust.base_url}/app/search",
            params={"q": "ok"},
            headers={"X-Forwarded-For": ip_factory()},
            timeout=5.0,
        )
        assert r.status_code == 200

    srv_no_trust = make_e2e_server(
        trust_proxy_headers=False, rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50
    )
    codes = [
        httpx.get(
            f"{srv_no_trust.base_url}/app/search",
            params={"q": f"ok_{i}"},
            headers={"X-Forwarded-For": ip_factory()},
            timeout=5.0,
        ).status_code
        for i in range(4)
    ]
    assert codes[:2] == [200, 200]
    assert 429 in codes[2:]


def test_e2e_t3_08_multi_pass_normalization_with_catalog_and_logger(
    e2e_client: Any, ip_factory: Any
) -> None:
    """E2E-T3-08: Double-encoded LFI/traversal, + SQLi, HTML-entity XSS all block and log."""
    r1 = e2e_client.client.get(
        "/app/file?name=%252e%252e%252fetc%252fpasswd",
        headers=e2e_client.xff_headers(ip_factory()),
    )
    r2 = e2e_client.client.get(
        "/app/search?q=1+UNION+SELECT+1,2--",
        headers=e2e_client.xff_headers(ip_factory()),
    )
    r3 = e2e_client.client.post(
        "/app/comment",
        json={"author": "u", "comment": "&lt;script&gt;alert(1)&lt;/script&gt;"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r1.status_code == 403
    assert r2.status_code == 403 and r2.json()["detection_category"] == "SQL_INJECTION"
    assert r3.status_code == 403 and r3.json()["detection_category"] == "XSS"
    events = h.read_jsonl_events(Path(e2e_client.settings.log_path))
    assert len(events) == 3
    assert all(e["decision"] == "block" and e["evidence"] for e in events)


def test_e2e_t3_09_lfi_priority_propagates_to_stats_and_metrics(
    e2e_client: Any, ip_factory: Any
) -> None:
    """E2E-T3-09: ../../etc/passwd counts as primary LFI in /api/stats and /metrics; traversal stays distinct."""
    e2e_client.client.get(
        "/app/file",
        params={"name": "../../etc/passwd"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    e2e_client.client.get(
        "/app/file",
        params={"name": "../../../some/dir/readme.txt"},
        headers=e2e_client.xff_headers(ip_factory()),
    )

    stats = e2e_client.client.get("/api/stats").json()
    assert stats["category_counts"].get("LFI", 0) == 1
    assert stats["category_counts"].get("DIRECTORY_TRAVERSAL", 0) == 1

    samples = h.parse_prometheus_samples(e2e_client.client.get("/metrics").text)
    assert h.sum_metric(samples, "sentinelshield_blocked_requests_total", category="LFI") == 1.0
    assert (
        h.sum_metric(
            samples, "sentinelshield_blocked_requests_total", category="DIRECTORY_TRAVERSAL"
        )
        == 1.0
    )


def test_e2e_t3_10_automated_scanning_triggers_flagging_and_telemetry(
    make_client: Any,
) -> None:
    """E2E-T3-10: Probing >scan_threshold distinct paths emits AUTOMATED_SCANNING across all feeds."""
    bundle = make_client(
        scan_threshold=8, rate_limit_max_requests=50, brute_force_threshold=50
    )
    hdrs = bundle.xff_headers()
    paths = [
        "/app/admin",
        "/app/.env",
        "/app/wp-login.php",
        "/app/config.bak",
        "/app/phpinfo.php",
        "/app/backup.zip",
        "/app/debug",
        "/app/server-status",
        "/app/secret",
    ]
    codes = [bundle.client.get(p, headers=hdrs).status_code for p in paths]
    assert 429 in codes
    assert any(
        a["category"] == "AUTOMATED_SCANNING"
        for a in bundle.client.get("/api/alerts").json()["alerts"]
    )
    flagged = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    assert any(f["source_ip"] == bundle.client_ip for f in flagged)


def test_e2e_t3_11_malicious_violations_escalate_to_permanent_and_gauge(
    make_client: Any,
) -> None:
    """E2E-T3-11: perm_ban_violation_threshold=3 malicious blocks escalate IP to permanent_flagged."""
    bundle = make_client(
        perm_ban_violation_threshold=3, temp_ban_seconds=1, rate_limit_max_requests=50
    )
    hdrs = bundle.xff_headers()
    for i in range(2):
        assert (
            bundle.client.get(
                "/app/search", params={"q": f"' OR {i}={i}--"}, headers=hdrs
            ).status_code
            == 403
        )
    time.sleep(1.25)
    assert (
        bundle.client.get(
            "/app/search", params={"q": "' OR 2=2--"}, headers=hdrs
        ).status_code
        == 403
    )
    r_benign = bundle.client.get("/app", headers=hdrs)
    assert r_benign.status_code == 429
    assert r_benign.json()["ip_status"] == "permanent_flagged"

    samples = h.parse_prometheus_samples(bundle.client.get("/metrics").text)
    assert (
        h.sum_metric(samples, "sentinelshield_flagged_ips_active", status="permanent_flagged")
        == 1.0
    )


def test_e2e_t3_12_protected_app_vs_management_bypass_for_banned_ip(
    make_client: Any,
) -> None:
    """E2E-T3-12: Permanently banned IP gets 429 on /app/* and 200 on all management routes."""
    bundle = make_client(
        rate_limit_max_requests=1,
        perm_ban_violation_threshold=1,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    hdrs = bundle.xff_headers("10.0.9.9")
    bundle.client.get("/app/search", params={"q": "1"}, headers=hdrs)
    assert bundle.client.get("/app/search", params={"q": "2"}, headers=hdrs).status_code == 429
    assert bundle.client.get("/app", headers=hdrs).status_code == 429
    assert (
        bundle.client.post(
            "/app/login", json={"username": "u", "password": "p"}, headers=hdrs
        ).status_code
        == 429
    )

    for route in (
        "/health",
        "/metrics",
        "/dashboard",
        "/api/stats",
        "/api/events",
        "/api/alerts",
        "/api/flagged-ips",
        "/api/rules",
    ):
        assert bundle.client.get(route, headers=hdrs).status_code == 200


def test_e2e_t3_13_login_form_vs_json_body_inspection_parity(
    e2e_client: Any, ip_factory: Any
) -> None:
    """E2E-T3-13: SQLi via JSON and form-urlencoded on POST /app/login both block on body."""
    r1 = e2e_client.client.post(
        "/app/login",
        json={"username": "admin' OR '1'='1", "password": "x"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    r2 = e2e_client.client.post(
        "/app/login",
        data={"username": "admin' OR '1'='1", "password": "x"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    for r in (r1, r2):
        assert r.status_code == 403
        assert r.json()["detection_category"] == "SQL_INJECTION"
        assert r.json()["matched_surface"] == "body"


def test_e2e_t3_14_safe_browser_headers_vs_malicious_custom_header(
    e2e_client: Any, ip_factory: Any
) -> None:
    """E2E-T3-14: Complex browser headers allow with 0 alerts; malicious custom header blocks."""
    r_ok = e2e_client.client.get(
        "/app/search",
        params={"q": "waf"},
        headers=e2e_client.xff_headers(
            ip_factory(),
            **{
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
                "Cookie": "session=abc_123; theme=dark",
            },
        ),
    )
    assert r_ok.status_code == 200
    assert e2e_client.client.get("/api/alerts").json()["alerts"] == []

    r_bad = e2e_client.client.get(
        "/app/search",
        params={"q": "waf"},
        headers=e2e_client.xff_headers(ip_factory(), **{"X-Custom": "' OR 1=1 --"}),
    )
    assert r_bad.status_code == 403
    assert r_bad.json()["matched_surface"] == "headers"
    assert r_bad.json()["detection_category"] == "SQL_INJECTION"
    assert len(e2e_client.client.get("/api/alerts").json()["alerts"]) == 1


def test_e2e_t3_15_env_vars_create_app_defaults_enforced_at_runtime(
    monkeypatch: pytest.MonkeyPatch,
    make_suspicious_rules_file: Any,
    tmp_path: Path,
    client_ip: str,
) -> None:
    """E2E-T3-15: SENTINELSHIELD_* env vars drive create_app() rate-limit & suspicious policy."""
    create_app = h.import_sut_attr("sentinelshield.main", "create_app")
    get_settings = h.import_sut_attr("sentinelshield.config", "get_settings")
    if hasattr(get_settings, "cache_clear"):
        get_settings.cache_clear()

    rules_path, token = make_suspicious_rules_file(include_default_rules=True)
    monkeypatch.setenv("SENTINELSHIELD_RATE_LIMIT_MAX_REQUESTS", "2")
    monkeypatch.setenv("SENTINELSHIELD_SUSPICIOUS_ACTION", "block")
    monkeypatch.setenv("SENTINELSHIELD_RULES_PATH", str(rules_path))
    monkeypatch.setenv("SENTINELSHIELD_DB_PATH", str(tmp_path / "env.db"))
    monkeypatch.setenv("SENTINELSHIELD_LOG_PATH", str(tmp_path / "env.jsonl"))
    monkeypatch.setenv("SENTINELSHIELD_TRUST_PROXY_HEADERS", "true")

    from fastapi.testclient import TestClient

    try:
        app = create_app()
        with TestClient(app) as tc:
            r_susp = tc.get(
                "/app/search", params={"q": token}, headers={"X-Forwarded-For": client_ip}
            )
            assert r_susp.status_code == 403
            tc.get("/app/search", params={"q": "a"}, headers={"X-Forwarded-For": client_ip})
            r_rl = tc.get(
                "/app/search", params={"q": "b"}, headers={"X-Forwarded-For": client_ip}
            )
            assert r_rl.status_code == 429
    finally:
        if hasattr(get_settings, "cache_clear"):
            get_settings.cache_clear()


def test_e2e_t3_16_canonical_models_parity_across_api_and_jsonl(
    make_client: Any, ip_factory: Any
) -> None:
    """E2E-T3-16: Every item in /api/events, /api/alerts, /api/flagged-ips, /api/rules validates against models."""
    sec_event_cls = h.import_sut_attr("sentinelshield.models", "SecurityEvent")
    alert_cls = h.import_sut_attr("sentinelshield.models", "AlertEvent")
    flagged_cls = h.import_sut_attr("sentinelshield.models", "FlaggedIPState")
    rule_cls = h.import_sut_attr("sentinelshield.models", "RuleDefinition")

    bundle = make_client(rate_limit_max_requests=1, brute_force_threshold=50, scan_threshold=50)
    bundle.client.get(
        "/app/search", params={"q": "ok"}, headers=bundle.xff_headers(ip_factory())
    )
    bundle.client.get(
        "/app/search", params={"q": "' OR 1=1--"}, headers=bundle.xff_headers(ip_factory())
    )
    ip_rl = ip_factory()
    bundle.client.get("/app/search", params={"q": "1"}, headers=bundle.xff_headers(ip_rl))
    bundle.client.get("/app/search", params={"q": "2"}, headers=bundle.xff_headers(ip_rl))

    events = bundle.client.get("/api/events").json()["events"]
    jsonl_records = h.read_jsonl_events(Path(bundle.settings.log_path))
    alerts = bundle.client.get("/api/alerts").json()["alerts"]
    flagged = bundle.client.get("/api/flagged-ips").json()["flagged_ips"]
    rules = bundle.client.get("/api/rules").json()["rules"]

    assert len(events) > 0
    assert len(jsonl_records) > 0
    assert len(alerts) > 0
    assert len(flagged) > 0
    assert len(rules) > 0

    for ev in events:
        sec_event_cls.model_validate(ev)
    for ev in jsonl_records:
        sec_event_cls.model_validate(ev)
    for al in alerts:
        alert_cls.model_validate(al)
    for fl in flagged:
        flagged_cls.model_validate(fl)
    for rl in rules:
        rule_cls.model_validate(rl)


def test_e2e_t3_17_dashboard_js_and_live_api_field_parity(e2e_client: Any) -> None:
    """E2E-T3-17: Every /api/* feed and field parsed by dashboard.js exists in live responses."""
    e2e_client.client.get(
        "/app/search", params={"q": "' OR 1=1--"}, headers=e2e_client.xff_headers()
    )
    js = e2e_client.client.get("/static/js/dashboard.js").text
    stats = e2e_client.client.get("/api/stats").json()
    events = e2e_client.client.get("/api/events").json()
    alerts = e2e_client.client.get("/api/alerts").json()
    flagged = e2e_client.client.get("/api/flagged-ips").json()

    assert "/api/stats" in js and "total_requests" in stats and "total_requests" in js
    assert "/api/events" in js and "events" in events
    assert "/api/alerts" in js and "alerts" in alerts
    assert "/api/flagged-ips" in js and "flagged_ips" in flagged


def test_e2e_t3_18_grafana_promql_vs_live_metrics_output(
    make_client: Any, ip_factory: Any
) -> None:
    """E2E-T3-18: 100% of Grafana PromQL metric names and labels appear in live /metrics."""
    bundle = make_client(rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50)
    ip_rl = ip_factory()
    bundle.client.get("/app/search", params={"q": "1"}, headers=bundle.xff_headers(ip_rl))
    bundle.client.get("/app/search", params={"q": "2"}, headers=bundle.xff_headers(ip_rl))
    bundle.client.get("/app/search", params={"q": "3"}, headers=bundle.xff_headers(ip_rl))
    bundle.client.get(
        "/app/search", params={"q": "' OR 1=1--"}, headers=bundle.xff_headers(ip_factory())
    )

    samples = h.parse_prometheus_samples(bundle.client.get("/metrics").text)
    live_metrics = set(samples.keys())
    live_labels = {k for lst in samples.values() for lbls, _ in lst for k in lbls}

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
            m, l = h.extract_promql_metrics_and_labels(expr)
            assert m.issubset(live_metrics)
            assert l.issubset(live_labels)


def test_e2e_t3_19_practical_guide_matches_live_routes_and_rules(
    e2e_client: Any,
) -> None:
    """E2E-T3-19: Routes and attack categories documented in practical_guide.md match live SUT."""
    guide = (h.REPO_ROOT / "docs" / "practical_guide.md").read_text(encoding="utf-8")
    rules = e2e_client.client.get("/api/rules").json()["rules"]
    cats = {r["category"] for r in rules}
    for cat in ("SQL_INJECTION", "XSS", "LFI", "DIRECTORY_TRAVERSAL", "COMMAND_INJECTION"):
        assert cat in cats
        assert cat in guide or cat.replace("_", " ").lower() in guide.lower()
    for ep in ("/app", "/dashboard", "/metrics", "/health", "/api/stats"):
        assert ep in guide


def test_e2e_t3_20_campaign_artifacts_reconcile_with_final_report() -> None:
    """E2E-T3-20: Campaign JSONL + summary JSON reconcile numerically with final_report.md."""
    jsonl_files, json_files = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    summary = h.load_primary_summary_json(json_files)
    report = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8")

    assert str(len(events)) in report
    assert str(h.extract_summary_int(summary, "blocked_requests", "blocked")) in report
    for ip in h.extract_summary_flagged_ips(summary):
        assert ip in report


def test_e2e_t3_21_campaign_screenshots_and_logs_reconcile_with_journal() -> None:
    """E2E-T3-21: Journal screenshot links and log snippets reconcile with docs/screenshots & artifacts."""
    journal = h.REPO_ROOT / "docs" / "practical_journal.md"
    text = journal.read_text(encoding="utf-8")
    pngs = {p.resolve() for p in h.discover_screenshots()}
    linked_pngs = {
        (journal.parent / rel).resolve()
        for _, rel in re.findall(r"!\[([^\]]*)\]\(([^)]+)\)", text)
    }
    assert linked_pngs and linked_pngs.issubset(pngs)

    jsonl_files, _ = h.discover_campaign_artifacts()
    event_ids = {e["event_id"] for e in h.read_jsonl_events(jsonl_files[0])}
    cited_ids = set(re.findall(r'"event_id"\s*:\s*"([^"]+)"', text))
    assert cited_ids and cited_ids.issubset(event_ids)


def test_e2e_t3_22_multi_surface_simultaneous_attack_exposes_all_matches(
    e2e_client: Any,
) -> None:
    """E2E-T3-22: Single request hitting query XSS, header CMDi, body SQLi logs multi-category event."""
    r = e2e_client.client.post(
        "/app/echo",
        params={"q": "<script>alert(1)</script>"},
        json={"k": "' OR 1=1--"},
        headers=e2e_client.xff_headers(**{"X-Probe": ";cat /etc/passwd"}),
    )
    assert r.status_code == 403
    events = e2e_client.client.get("/api/events").json()["events"]
    assert len(events) == 1
    ev = events[0]
    assert len(ev["matched_categories"]) >= 2
    assert len(ev["matched_rules"]) >= 2
