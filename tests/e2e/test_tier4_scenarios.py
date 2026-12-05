"""Tier 4 Opaque-Box E2E Tests: Real-World Application Scenarios (11 workloads)."""

from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

from . import conftest as h


def test_e2e_t4_01_normal_multi_step_student_session_zero_false_positives(
    e2e_client: Any,
) -> None:
    """E2E-T4-01 [MANDATED]: Realistic 12-step benign student session has 0 false positives."""
    c = e2e_client.client
    hdrs = e2e_client.xff_headers("198.51.100.10")

    steps = [
        c.get("/app", headers=hdrs),
        c.get("/app/search", params={"q": "web security basics"}, headers=hdrs),
        c.get("/app/search", params={"q": "python list comprehension"}, headers=hdrs),
        c.get("/app/search", params={"q": "http status 404"}, headers=hdrs),
        c.get("/app/file", params={"name": "readme.txt"}, headers=hdrs),
        c.get("/app/file", params={"name": "sample.txt"}, headers=hdrs),
        c.get("/app/tools/ping", params={"host": "localhost"}, headers=hdrs),
        c.post(
            "/app/login",
            json={"username": "student1", "password": "lab_password"},
            headers=hdrs,
        ),
        c.post(
            "/app/comment",
            json={"author": "student1", "comment": "Great demo of WAF logging!"},
            headers=hdrs,
        ),
        c.post("/app/echo", json={"note": "normal echo"}, headers=hdrs),
        c.get("/app/search", params={"q": "firewall architecture"}, headers=hdrs),
        c.get("/app/tools/ping", params={"host": "127.0.0.1"}, headers=hdrs),
    ]
    assert all(r.status_code == 200 for r in steps)
    assert c.get("/dashboard").status_code == 200

    stats = c.get("/api/stats").json()
    assert stats["total_requests"] == 12
    assert stats["allowed_requests"] == 12
    assert stats["blocked_requests"] == 0
    assert stats["malicious_requests"] == 0
    assert stats["active_alerts_count"] == 0
    assert stats["flagged_ips_count"] == 0

    samples = h.parse_prometheus_samples(c.get("/metrics").text)
    assert h.sum_metric(samples, "sentinelshield_blocked_requests_total") == 0.0


def test_e2e_t4_02_automated_vulnerability_scanner_simulation(
    e2e_client: Any,
) -> None:
    """E2E-T4-02 [MANDATED]: Scanner probing 15 distinct /app/* paths triggers AUTOMATED_SCANNING."""
    c = e2e_client.client
    scanner_ip = "203.0.113.50"
    hdrs = e2e_client.xff_headers(scanner_ip)
    probe_paths = [
        "/app/admin",
        "/app/.env",
        "/app/wp-login.php",
        "/app/config.bak",
        "/app/phpinfo.php",
        "/app/api/users",
        "/app/debug",
        "/app/backup.tar.gz",
        "/app/server-status",
        "/app/phpmyadmin",
        "/app/git/config",
        "/app/robots.txt",
        "/app/console",
        "/app/actuator/health",
        "/app/swagger.json",
    ]
    codes = [c.get(p, headers=hdrs).status_code for p in probe_paths]
    assert 429 in codes[7:]

    flagged = c.get("/api/flagged-ips").json()["flagged_ips"]
    entry = next(f for f in flagged if f["source_ip"] == scanner_ip)
    assert entry["status"] in ("temporary_flagged", "permanent_flagged")
    assert any("SCAN" in str(r).upper() for r in entry["reasons"])

    alerts = c.get("/api/alerts").json()["alerts"]
    assert any(a["category"] == "AUTOMATED_SCANNING" for a in alerts)

    samples = h.parse_prometheus_samples(c.get("/metrics").text)
    assert h.sum_metric(samples, "sentinelshield_rate_limit_blocks_total") >= 1.0


def test_e2e_t4_03_credential_stuffing_brute_force_login_campaign(
    e2e_client: Any,
) -> None:
    """E2E-T4-03 [MANDATED]: Attacker brute-forcing POST /app/login is blocked; normal user stays 200."""
    c = e2e_client.client
    attacker_ip = "203.0.113.77"
    legit_ip = "198.51.100.20"

    codes = [
        c.post(
            "/app/login",
            json={"username": "admin", "password": "password123"},
            headers=e2e_client.xff_headers(attacker_ip),
        ).status_code
        for _ in range(8)
    ]
    assert 429 in codes

    legit_resp = c.post(
        "/app/login",
        json={"username": "alice", "password": "correct_password"},
        headers=e2e_client.xff_headers(legit_ip),
    )
    assert legit_resp.status_code == 200

    flagged = c.get("/api/flagged-ips").json()["flagged_ips"]
    assert any(f["source_ip"] == attacker_ip for f in flagged)
    assert not any(f["source_ip"] == legit_ip for f in flagged)
    assert any(
        a["category"] == "BRUTE_FORCE" for a in c.get("/api/alerts").json()["alerts"]
    )


def test_e2e_t4_04_multi_vector_obfuscated_attack_campaign(
    make_e2e_server: Any, ip_factory: Any
) -> None:
    """E2E-T4-04 [MANDATED]: 20 obfuscated attacks hit all 5 categories & 4 surfaces with 100% block."""
    srv = make_e2e_server(rate_limit_max_requests=50, perm_ban_violation_threshold=10)

    with httpx.Client(timeout=5.0) as client:
        # 4 SQLi (query, +, header, body)
        r_list = [
            client.get(
                f"{srv.base_url}/app/search?q=%27%20UnIoN%20sElEcT%201,2--",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.get(
                f"{srv.base_url}/app/search?q=admin%27+OR+1%3D1--",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.get(
                f"{srv.base_url}/app/search?q=ok",
                headers={"X-Forwarded-For": ip_factory(), "X-Sql": "' OR 1=1--"},
            ),
            client.post(
                f"{srv.base_url}/app/login",
                data={"username": "admin' OR '1'='1", "password": "x"},
                headers={"X-Forwarded-For": ip_factory()},
            ),
            # 4 XSS (query, double-encoded, header, HTML-entity body)
            client.get(
                f"{srv.base_url}/app/search?q=%3CsCrIpT%3Ealert(1)%3C/sCrIpT%3E",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.get(
                f"{srv.base_url}/app/search?q=%253Cscript%253Ealert(1)%253C/script%253E",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.get(
                f"{srv.base_url}/app/search?q=ok",
                headers={"X-Forwarded-For": ip_factory(), "X-Xss": "<img src=x onerror=alert(1)>"},
            ),
            client.post(
                f"{srv.base_url}/app/comment",
                json={"author": "eve", "comment": "&lt;script&gt;alert(1)&lt;/script&gt;"},
                headers={"X-Forwarded-For": ip_factory()},
            ),
            # 4 LFI (query, double-encoded, wrapper, body)
            client.get(
                f"{srv.base_url}/app/file?name=/etc/passwd",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.get(
                f"{srv.base_url}/app/file?name=%252e%252e%252fetc%252fpasswd",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.get(
                f"{srv.base_url}/app/file?name=php://filter/convert.base64-encode/resource=index.php",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.post(
                f"{srv.base_url}/app/echo",
                json={"file": "../../etc/shadow"},
                headers={"X-Forwarded-For": ip_factory()},
            ),
            # 4 Directory Traversal (query, backslash, header, raw URL)
            client.get(
                f"{srv.base_url}/app/file?name=../../../app/config.ini",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.get(
                f"{srv.base_url}/app/file?name=..\\..\\notes.txt",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.get(
                f"{srv.base_url}/app/search?q=ok",
                headers={"X-Forwarded-For": ip_factory(), "X-Path": "../../../../secret.txt"},
            ),
        ]
        for r in r_list:
            assert r.status_code == 403, f"Expected 403, got {r.status_code}: {r.text}"

        # Raw URL traversal request via http.client to preserve ..%2f
        st, _, _ = srv.raw_request(
            "GET",
            "/app/files/..%2f..%2fsecret.txt",
            headers={"X-Forwarded-For": ip_factory()},
        )
        assert st == 403

        # 4 Command Injection (query ;, query $(), header, body)
        for r in (
            client.get(
                f"{srv.base_url}/app/tools/ping?host=127.0.0.1;whoami",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.get(
                f"{srv.base_url}/app/tools/ping?host=$(id)",
                headers={"X-Forwarded-For": ip_factory()},
            ),
            client.get(
                f"{srv.base_url}/app/search?q=ok",
                headers={"X-Forwarded-For": ip_factory(), "X-Cmd": "127.0.0.1 && whoami"},
            ),
            client.post(
                f"{srv.base_url}/app/tools/ping",
                data={"host": "8.8.8.8 | id"},
                headers={"X-Forwarded-For": ip_factory()},
            ),
        ):
            assert r.status_code == 403

        stats = client.get(f"{srv.base_url}/api/stats").json()

    assert stats["total_requests"] == 20
    assert stats["blocked_requests"] == 20
    for cat in (
        "SQL_INJECTION",
        "XSS",
        "LFI",
        "DIRECTORY_TRAVERSAL",
        "COMMAND_INJECTION",
    ):
        assert stats["category_counts"].get(cat, 0) >= 1, f"Missing category {cat}"
    for surf in ("url", "query", "headers", "body"):
        assert stats["surface_counts"].get(surf, 0) >= 1, f"Missing surface {surf}"


def test_e2e_t4_05_end_to_end_observability_and_deliverable_audit(
    make_client: Any, ip_factory: Any
) -> None:
    """E2E-T4-05 [MANDATED]: Full live observability + Grafana PromQL + student deliverable audit."""
    bundle = make_client(rate_limit_max_requests=2, brute_force_threshold=50, scan_threshold=50)
    c = bundle.client
    ip_rl = ip_factory()
    c.get("/app/search", params={"q": "normal"}, headers=bundle.xff_headers(ip_rl))
    c.get("/app/search", params={"q": "normal2"}, headers=bundle.xff_headers(ip_rl))
    c.get("/app/search", params={"q": "normal3"}, headers=bundle.xff_headers(ip_rl))
    c.get("/app/search", params={"q": "' OR 1=1--"}, headers=bundle.xff_headers(ip_factory()))

    assert c.get("/dashboard").status_code == 200
    stats = c.get("/api/stats").json()
    assert stats["total_requests"] == 4 and stats["blocked_requests"] == 2

    samples = h.parse_prometheus_samples(c.get("/metrics").text)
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
            if expr:
                m, l = h.extract_promql_metrics_and_labels(expr)
                assert m.issubset(live_metrics) and l.issubset(live_labels)

    # Audit committed student deliverables & reconciliation
    assert (h.REPO_ROOT / "docs" / "practical_guide.md").exists()
    assert (h.REPO_ROOT / "scripts" / "run_campaign.py").exists()
    jsonl_files, json_files = h.discover_campaign_artifacts()
    events = h.read_jsonl_events(jsonl_files[0])
    summary = h.load_primary_summary_json(json_files)
    assert h.extract_summary_int(summary, "total_requests", "total") == len(events)

    pngs = h.discover_screenshots()
    assert len(pngs) >= 2
    for png in pngs:
        h.validate_png_screenshot(png)

    journal = (h.REPO_ROOT / "docs" / "practical_journal.md").read_text(encoding="utf-8")
    report = (h.REPO_ROOT / "docs" / "final_report.md").read_text(encoding="utf-8")
    assert str(len(events)) in journal and str(len(events)) in report


def test_e2e_t4_06_mixed_benign_and_hostile_concurrent_multi_tenant_traffic(
    make_e2e_server: Any,
) -> None:
    """E2E-T4-06: 5 concurrent clients (3 normal=30, 1 attacker=6, 1 flooder=25) -> exact 61 events."""
    srv = make_e2e_server(
        rate_limit_max_requests=15, brute_force_threshold=50, scan_threshold=50
    )

    def _run_normal(tenant_idx: int) -> list[int]:
        ip = f"198.51.100.{10 + tenant_idx}"
        with httpx.Client(timeout=5.0) as cl:
            return [
                cl.get(
                    f"{srv.base_url}/app/search",
                    params={"q": f"benign_{tenant_idx}_{i}"},
                    headers={"X-Forwarded-For": ip},
                ).status_code
                for i in range(10)
            ]

    def _run_attacker() -> list[int]:
        ip = "203.0.113.200"
        payloads = [
            ("GET", "/app/search", {"q": "' OR 1=1--"}, None),
            ("GET", "/app/search", {"q": "<script>alert(1)</script>"}, None),
            ("GET", "/app/file", {"name": "/etc/passwd"}, None),
            ("GET", "/app/tools/ping", {"host": "127.0.0.1;id"}, None),
            ("POST", "/app/login", None, {"username": "admin' OR '1'='1", "password": "x"}),
            ("POST", "/app/comment", None, {"author": "x", "comment": "<svg onload=alert(1)>"}),
        ]
        out: list[int] = []
        with httpx.Client(timeout=5.0) as cl:
            for method, path, params, jbody in payloads:
                if method == "GET":
                    out.append(
                        cl.get(
                            f"{srv.base_url}{path}",
                            params=params,
                            headers={"X-Forwarded-For": ip},
                        ).status_code
                    )
                else:
                    out.append(
                        cl.post(
                            f"{srv.base_url}{path}",
                            json=jbody,
                            headers={"X-Forwarded-For": ip},
                        ).status_code
                    )
        return out

    def _run_flooder() -> list[int]:
        ip = "203.0.113.201"
        with httpx.Client(timeout=5.0) as cl:
            return [
                cl.get(
                    f"{srv.base_url}/app/search",
                    params={"q": f"flood_{i}"},
                    headers={"X-Forwarded-For": ip},
                ).status_code
                for i in range(25)
            ]

    with ThreadPoolExecutor(max_workers=5) as pool:
        f_normals = [pool.submit(_run_normal, t) for t in range(3)]
        f_att = pool.submit(_run_attacker)
        f_flood = pool.submit(_run_flooder)
        normal_codes = [code for fut in f_normals for code in fut.result()]
        att_codes = f_att.result()
        flood_codes = f_flood.result()

    assert all(c == 200 for c in normal_codes) and len(normal_codes) == 30
    assert all(c in (403, 429) for c in att_codes)
    assert 429 in flood_codes

    jsonl = h.read_jsonl_events(Path(srv.settings.log_path))
    sqlite_rows = h.query_sqlite_events(Path(srv.settings.db_path))
    stats = httpx.get(f"{srv.base_url}/api/stats", timeout=5.0).json()
    assert len(jsonl) == len(sqlite_rows) == stats["total_requests"] == 61


def test_e2e_t4_07_ttl_cooldown_and_permanent_ban_lifecycle(make_client: Any) -> None:
    """E2E-T4-07: Full lifecycle clean -> temporary_flagged -> clean -> permanent_flagged."""
    bundle = make_client(
        rate_limit_max_requests=3,
        rate_limit_window_seconds=1,
        temp_ban_seconds=1,
        perm_ban_violation_threshold=3,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    c = bundle.client
    ip = "203.0.113.88"
    hdrs = bundle.xff_headers(ip)

    # Violation 1 (rate limit) -> temporary_flagged
    for i in range(3):
        assert c.get("/app/search", params={"q": f"v1_{i}"}, headers=hdrs).status_code == 200
    r_v1 = c.get("/app/search", params={"q": "v1_block"}, headers=hdrs)
    assert r_v1.status_code == 429
    assert r_v1.json()["ip_status"] == "temporary_flagged"

    # Cooldown -> clean
    time.sleep(1.25)
    assert c.get("/app", headers=hdrs).status_code == 200

    # Two more violations across cooldowns -> violation_count >= 3 -> permanent_flagged
    assert c.get("/app/search", params={"q": "' OR 1=1--"}, headers=hdrs).status_code == 403
    time.sleep(1.25)
    assert c.get("/app/search", params={"q": "' UNION SELECT 1--"}, headers=hdrs).status_code == 403

    r_perm = c.get("/app", headers=hdrs)
    assert r_perm.status_code == 429
    assert r_perm.json()["ip_status"] == "permanent_flagged"

    time.sleep(1.25)
    assert c.get("/app", headers=hdrs).status_code == 429
    samples = h.parse_prometheus_samples(c.get("/metrics").text)
    assert (
        h.sum_metric(samples, "sentinelshield_flagged_ips_active", status="permanent_flagged")
        == 1.0
    )


def test_e2e_t4_08_operator_observability_survival_during_active_flood(
    make_client: Any,
) -> None:
    """E2E-T4-08: Observability routes stay 200 with live flood telemetry during active flood."""
    bundle = make_client(
        rate_limit_max_requests=5,
        perm_ban_violation_threshold=2,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    c = bundle.client
    flooder_ip = "203.0.113.99"
    for i in range(25):
        c.get(
            "/app/search",
            params={"q": f"flood_{i}"},
            headers=bundle.xff_headers(flooder_ip),
        )

    assert (
        c.get("/app/search", params={"q": "more"}, headers=bundle.xff_headers(flooder_ip)).status_code
        == 429
    )

    for caller_hdrs in ({}, bundle.xff_headers(flooder_ip)):
        for ep in (
            "/health",
            "/dashboard",
            "/api/stats",
            "/api/events",
            "/api/alerts",
            "/api/flagged-ips",
            "/metrics",
        ):
            assert c.get(ep, headers=caller_hdrs).status_code == 200
    assert c.get("/api/stats").json()["blocked_requests"] >= 20


def test_e2e_t4_09_browser_style_html_workbench_and_form_submissions(
    e2e_client: Any, ip_factory: Any
) -> None:
    """E2E-T4-09: Workbench HTML serves offline-safe and form-urlencoded submissions enforce WAF."""
    c = e2e_client.client
    page = c.get("/app", headers=e2e_client.xff_headers(ip_factory()))
    assert page.status_code == 200
    for target in ("/app/search", "/app/login", "/app/comment", "/app/tools/ping", "/app/file"):
        assert target in page.text

    assert (
        c.post(
            "/app/login",
            data={"username": "student", "password": "lab"},
            headers=e2e_client.xff_headers(ip_factory()),
        ).status_code
        == 200
    )
    assert (
        c.post(
            "/app/comment",
            data={"author": "student", "comment": "Testing form submission"},
            headers=e2e_client.xff_headers(ip_factory()),
        ).status_code
        == 200
    )
    r_bad = c.post(
        "/app/comment",
        data={"author": "eve", "comment": "<script>alert(1)</script>"},
        headers=e2e_client.xff_headers(ip_factory()),
    )
    assert r_bad.status_code == 403
    assert r_bad.json()["detection_category"] == "XSS"


def test_e2e_t4_10_hardened_vs_permissive_deployment_policy_profiles(
    make_e2e_server: Any, make_suspicious_rules_file: Any, ip_factory: Any
) -> None:
    """E2E-T4-10: Permissive vs hardened profiles enforce suspicious_action & trust_proxy_headers."""
    rules_path, token = make_suspicious_rules_file(include_default_rules=True)

    srv_perm = make_e2e_server(
        rules_path=rules_path,
        trust_proxy_headers=True,
        suspicious_action="allow",
        rate_limit_max_requests=2,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    srv_hard = make_e2e_server(
        rules_path=rules_path,
        trust_proxy_headers=False,
        suspicious_action="block",
        rate_limit_max_requests=2,
        brute_force_threshold=50,
        scan_threshold=50,
    )

    with httpx.Client(timeout=5.0) as cl:
        # Suspicious probe
        assert (
            cl.get(
                f"{srv_perm.base_url}/app/search",
                params={"q": token},
                headers={"X-Forwarded-For": ip_factory()},
            ).status_code
            == 200
        )
        assert (
            cl.get(
                f"{srv_hard.base_url}/app/search",
                params={"q": token},
                headers={"X-Forwarded-For": ip_factory()},
            ).status_code
            == 403
        )

        # Header-rotating flood
        perm_codes = [
            cl.get(
                f"{srv_perm.base_url}/app/search",
                params={"q": f"p{i}"},
                headers={"X-Forwarded-For": ip_factory()},
            ).status_code
            for i in range(4)
        ]
        hard_codes = [
            cl.get(
                f"{srv_hard.base_url}/app/search",
                params={"q": f"h{i}"},
                headers={"X-Forwarded-For": ip_factory()},
            ).status_code
            for i in range(4)
        ]

    assert all(code == 200 for code in perm_codes)
    assert 429 in hard_codes


def test_e2e_t4_11_server_restart_and_audit_trail_continuity(
    make_client: Any, tmp_path: Path, ip_factory: Any
) -> None:
    """E2E-T4-11: Audit trail and stats persist seamlessly across app restarts."""
    db_path = tmp_path / "restart.db"
    log_path = tmp_path / "restart.jsonl"

    b1 = make_client(
        db_path=db_path,
        log_path=log_path,
        rate_limit_max_requests=2,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    b1.client.get("/app/search", params={"q": "ok1"}, headers=b1.xff_headers(ip_factory()))
    b1.client.get("/app/search", params={"q": "ok2"}, headers=b1.xff_headers(ip_factory()))
    b1.client.get(
        "/app/search", params={"q": "' OR 1=1--"}, headers=b1.xff_headers(ip_factory())
    )
    ip_rl = ip_factory()
    b1.client.get("/app/search", params={"q": "r1"}, headers=b1.xff_headers(ip_rl))
    b1.client.get("/app/search", params={"q": "r2"}, headers=b1.xff_headers(ip_rl))
    b1.client.get("/app/search", params={"q": "r3"}, headers=b1.xff_headers(ip_rl))

    b2 = make_client(
        db_path=db_path,
        log_path=log_path,
        rate_limit_max_requests=2,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    b2.client.get("/app/search", params={"q": "ok3"}, headers=b2.xff_headers(ip_factory()))
    b2.client.get(
        "/app/search",
        params={"q": "<script>alert(1)</script>"},
        headers=b2.xff_headers(ip_factory()),
    )
    b2.client.get("/app/file", params={"name": "readme.txt"}, headers=b2.xff_headers(ip_factory()))
    b2.client.get(
        "/app/tools/ping",
        params={"host": "127.0.0.1;id"},
        headers=b2.xff_headers(ip_factory()),
    )

    stats = b2.client.get("/api/stats").json()
    assert stats["total_requests"] == 10
    assert len(h.read_jsonl_events(log_path)) == 10
    assert len(h.query_sqlite_events(db_path)) == 10
    assert len(b2.client.get("/api/alerts").json()["alerts"]) >= 4
