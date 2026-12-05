from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sentinelshield.config import Settings, get_settings
from sentinelshield.models import (
    AlertEvent,
    Classification,
    Decision,
    DetectionCategory,
    FlaggedIPState,
    InspectionResult,
    InspectionSurface,
    IPFlagStatus,
    RateLimitDecision,
    RuleDefinition,
    RuleMatch,
    SecurityEvent,
)
from sentinelshield.rate_limiter import RateLimiter, resolve_client_ip
from sentinelshield.rules import InspectionEngine


# ---------------------------------------------------------------------------
# F0.1 — Configuration & Policy Schema
# ---------------------------------------------------------------------------


def test_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "SENTINELSHIELD_HOST",
        "SENTINELSHIELD_PORT",
        "SENTINELSHIELD_DB_PATH",
        "SENTINELSHIELD_LOG_PATH",
        "SENTINELSHIELD_RULES_PATH",
        "SENTINELSHIELD_RATE_LIMIT_WINDOW_SECONDS",
        "SENTINELSHIELD_RATE_LIMIT_MAX_REQUESTS",
        "SENTINELSHIELD_BRUTE_FORCE_THRESHOLD",
        "SENTINELSHIELD_SCAN_THRESHOLD",
        "SENTINELSHIELD_TEMP_BAN_SECONDS",
        "SENTINELSHIELD_PERM_BAN_VIOLATION_THRESHOLD",
        "SENTINELSHIELD_TRUST_PROXY_HEADERS",
        "SENTINELSHIELD_SUSPICIOUS_ACTION",
        "SENTINELSHIELD_PROTECTED_PREFIXES",
    ):
        monkeypatch.delenv(key, raising=False)

    settings = Settings(_env_file=None)
    assert settings.host == "127.0.0.1"
    assert settings.port == 8000
    assert settings.db_path == Path("data/sentinelshield.db")
    assert settings.log_path == Path("logs/security_events.jsonl")
    assert settings.rules_path.name == "signatures.yaml"
    assert settings.rules_path.exists()
    assert settings.rate_limit_window_seconds == 60
    assert settings.rate_limit_max_requests == 20
    assert settings.brute_force_threshold == 5
    assert settings.scan_threshold == 8
    assert settings.temp_ban_seconds == 120
    assert settings.perm_ban_violation_threshold == 3
    assert settings.trust_proxy_headers is True
    assert settings.suspicious_action == "allow"
    assert settings.protected_prefixes == ("/app",)


def test_settings_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = Path("custom_data/custom.db")
    log_file = Path("custom_logs/custom.jsonl")
    monkeypatch.setenv("SENTINELSHIELD_PORT", "9090")
    monkeypatch.setenv("SENTINELSHIELD_DB_PATH", str(db_file))
    monkeypatch.setenv("SENTINELSHIELD_LOG_PATH", str(log_file))
    monkeypatch.setenv("SENTINELSHIELD_RATE_LIMIT_MAX_REQUESTS", "42")
    monkeypatch.setenv("SENTINELSHIELD_TRUST_PROXY_HEADERS", "false")
    monkeypatch.setenv("SENTINELSHIELD_SUSPICIOUS_ACTION", "block")
    monkeypatch.setenv("SENTINELSHIELD_PROTECTED_PREFIXES", "/app, /v2")

    settings = get_settings()
    assert settings.port == 9090
    assert settings.db_path == db_file
    assert settings.log_path == log_file
    assert settings.rate_limit_max_requests == 42
    assert settings.trust_proxy_headers is False
    assert settings.suspicious_action == "block"
    assert settings.protected_prefixes == ("/app", "/v2")

    monkeypatch.setenv("SENTINELSHIELD_PROTECTED_PREFIXES", '["/app", "/api-v1"]')
    settings_json = get_settings()
    assert settings_json.protected_prefixes == ("/app", "/api-v1")


# ---------------------------------------------------------------------------
# F0.2 — Canonical Models & Serialization
# ---------------------------------------------------------------------------


def test_models_roundtrip_serialization() -> None:
    assert Classification.NORMAL is Classification.normal
    assert Decision.BLOCK is Decision.block
    assert InspectionSurface.QUERY is InspectionSurface.query
    assert IPFlagStatus.TEMPORARY_FLAGGED is IPFlagStatus.temporary_flagged

    rule = RuleDefinition(
        rule_id="SQLI-001",
        name="SQL Union",
        category=DetectionCategory.SQL_INJECTION,
        severity="malicious",
        targets=["query", "body"],
        pattern=r"(?i)\bunion\s+select\b",
        default_action=Decision.block,
        description="Union select rule",
    )
    assert RuleDefinition.model_validate_json(rule.model_dump_json()) == rule

    match = RuleMatch(
        rule_id="SQLI-001",
        name="SQL Union",
        category=DetectionCategory.SQL_INJECTION,
        severity="malicious",
        surface=InspectionSurface.query,
        evidence="UNION SELECT",
    )
    assert RuleMatch.model_validate_json(match.model_dump_json()) == match

    insp = InspectionResult(
        classification=Classification.malicious,
        detection_category=DetectionCategory.SQL_INJECTION,
        matched_categories=[DetectionCategory.SQL_INJECTION],
        matched_rules=[match],
        matched_surface=InspectionSurface.query,
        decision=Decision.block,
        evidence="UNION SELECT",
    )
    assert InspectionResult.model_validate_json(insp.model_dump_json()) == insp

    exp_dt = datetime(2026, 12, 2, 12, 30, 0, tzinfo=timezone.utc)
    rl_dec = RateLimitDecision(
        allowed=False,
        detection_category=DetectionCategory.RATE_LIMIT,
        ip_status=IPFlagStatus.temporary_flagged,
        reason="Rate limit exceeded",
        request_count_in_window=21,
        violation_count=1,
        expires_at=exp_dt,
    )
    assert RateLimitDecision.model_validate_json(rl_dec.model_dump_json()) == rl_dec

    sec_event = SecurityEvent(
        event_id="evt-001",
        timestamp="2026-12-02T12:00:00Z",
        source_ip="203.0.113.5",
        method="GET",
        path="/app/search",
        query_string="q=1%27+OR+1%3D1--",
        classification=Classification.malicious,
        detection_category=DetectionCategory.SQL_INJECTION,
        matched_categories=[DetectionCategory.SQL_INJECTION],
        matched_rules=["SQLI-002"],
        matched_surface=InspectionSurface.query,
        decision=Decision.block,
        status_code=403,
        evidence="' OR 1=1",
        ip_status=IPFlagStatus.clean,
        alert_id=None,
    )
    assert SecurityEvent.model_validate_json(sec_event.model_dump_json()) == sec_event

    alert = AlertEvent(
        alert_id="alt-001",
        timestamp="2026-12-02T12:00:00Z",
        source_ip="203.0.113.5",
        severity="high",
        category=DetectionCategory.SQL_INJECTION,
        decision=Decision.block,
        message="SQL Injection blocked",
        event_id="evt-001",
    )
    assert AlertEvent.model_validate_json(alert.model_dump_json()) == alert

    flagged = FlaggedIPState(
        source_ip="203.0.113.5",
        status=IPFlagStatus.temporary_flagged,
        violation_count=2,
        total_requests=25,
        reasons=["RATE_LIMIT", "SQL_INJECTION"],
        first_seen="2026-12-02T12:00:00Z",
        last_seen="2026-12-02T12:01:00Z",
        expires_at="2026-12-02T12:03:00Z",
    )
    assert FlaggedIPState.model_validate_json(flagged.model_dump_json()) == flagged


# ---------------------------------------------------------------------------
# F1.1, F1.2, F1.3 — Signature Catalog & Inspection Engine
# ---------------------------------------------------------------------------


def _make_engine(suspicious_action: str = "allow") -> InspectionEngine:
    settings = Settings(_env_file=None, suspicious_action=suspicious_action)
    return InspectionEngine(settings.rules_path, suspicious_action=settings.suspicious_action)


def test_signature_catalog_completeness() -> None:
    engine = _make_engine()
    assert len(engine.rules) >= 20
    rule_ids = [r.rule_id for r in engine.rules]
    assert len(rule_ids) == len(set(rule_ids))

    expected_categories = {
        DetectionCategory.SQL_INJECTION,
        DetectionCategory.XSS,
        DetectionCategory.LFI,
        DetectionCategory.DIRECTORY_TRAVERSAL,
        DetectionCategory.COMMAND_INJECTION,
    }
    present_categories = {r.category for r in engine.rules}
    assert expected_categories.issubset(present_categories)

    for cat in expected_categories:
        cat_rules = [r for r in engine.rules if r.category == cat]
        assert any(r.severity == "malicious" for r in cat_rules)
        assert any(r.severity == "suspicious" for r in cat_rules)


@pytest.mark.parametrize(
    ("expected_category", "expected_surface", "path", "query", "headers", "body"),
    [
        # SQL_INJECTION across 4 surfaces
        (
            DetectionCategory.SQL_INJECTION,
            InspectionSurface.url,
            "/app/items/1' OR 1=1--",
            {},
            {},
            b"",
        ),
        (
            DetectionCategory.SQL_INJECTION,
            InspectionSurface.query,
            "/app/search",
            {"q": "' UNION SELECT username, password FROM users--"},
            {},
            b"",
        ),
        (
            DetectionCategory.SQL_INJECTION,
            InspectionSurface.headers,
            "/app/search",
            {"q": "laptop"},
            {"X-Lookup": "1; DROP TABLE users;--"},
            b"",
        ),
        (
            DetectionCategory.SQL_INJECTION,
            InspectionSurface.body,
            "/app/login",
            {},
            {"Content-Type": "application/json"},
            b'{"username": "admin\' OR \'1\'=\'1", "password": "x"}',
        ),
        # XSS across 4 surfaces
        (
            DetectionCategory.XSS,
            InspectionSurface.url,
            "/app/profile/<script>alert(1)</script>",
            {},
            {},
            b"",
        ),
        (
            DetectionCategory.XSS,
            InspectionSurface.query,
            "/app/search",
            {"q": "<img src=x onerror=alert(1)>"},
            {},
            b"",
        ),
        (
            DetectionCategory.XSS,
            InspectionSurface.headers,
            "/app/search",
            {},
            {"User-Agent": "Mozilla/5.0 <svg onload=alert(1)>"},
            b"",
        ),
        (
            DetectionCategory.XSS,
            InspectionSurface.body,
            "/app/comment",
            {},
            {"Content-Type": "application/x-www-form-urlencoded"},
            b"author=bob&comment=%3Cscript%3Edocument.cookie%3C%2Fscript%3E",
        ),
        # LFI across 4 surfaces
        (
            DetectionCategory.LFI,
            InspectionSurface.url,
            "/app/files/etc/passwd",
            {},
            {},
            b"",
        ),
        (
            DetectionCategory.LFI,
            InspectionSurface.query,
            "/app/file",
            {"name": "php://filter/convert.base64-encode/resource=index.php"},
            {},
            b"",
        ),
        (
            DetectionCategory.LFI,
            InspectionSurface.headers,
            "/app/file",
            {},
            {"X-Template": "/proc/self/environ"},
            b"",
        ),
        (
            DetectionCategory.LFI,
            InspectionSurface.body,
            "/app/echo",
            {},
            {"Content-Type": "application/json"},
            b'{"path": "C:\\\\Windows\\\\win.ini"}',
        ),
        # DIRECTORY_TRAVERSAL across 4 surfaces (generic paths not matching LFI sensitive targets)
        (
            DetectionCategory.DIRECTORY_TRAVERSAL,
            InspectionSurface.url,
            "/app/files/../../secret.txt",
            {},
            {},
            b"",
        ),
        (
            DetectionCategory.DIRECTORY_TRAVERSAL,
            InspectionSurface.query,
            "/app/file",
            {"name": "../../../private/notes.txt"},
            {},
            b"",
        ),
        (
            DetectionCategory.DIRECTORY_TRAVERSAL,
            InspectionSurface.headers,
            "/app/file",
            {},
            {"X-Archive-Path": "..\\..\\backup\\db.tar"},
            b"",
        ),
        (
            DetectionCategory.DIRECTORY_TRAVERSAL,
            InspectionSurface.body,
            "/app/echo",
            {},
            {"Content-Type": "text/plain"},
            b"target=../../config/app.yml",
        ),
        # COMMAND_INJECTION across 4 surfaces
        (
            DetectionCategory.COMMAND_INJECTION,
            InspectionSurface.url,
            "/app/tools/ping; whoami",
            {},
            {},
            b"",
        ),
        (
            DetectionCategory.COMMAND_INJECTION,
            InspectionSurface.query,
            "/app/tools/ping",
            {"host": "127.0.0.1 && id"},
            {},
            b"",
        ),
        (
            DetectionCategory.COMMAND_INJECTION,
            InspectionSurface.headers,
            "/app/tools/ping",
            {},
            {"X-Diagnostic": "$(uname -a)"},
            b"",
        ),
        (
            DetectionCategory.COMMAND_INJECTION,
            InspectionSurface.body,
            "/app/tools/ping",
            {},
            {"Content-Type": "application/json"},
            b'{"host": "127.0.0.1 | ls -la"}',
        ),
    ],
)
def test_attack_categories_across_all_surfaces(
    expected_category: DetectionCategory,
    expected_surface: InspectionSurface,
    path: str,
    query: dict[str, str],
    headers: dict[str, str],
    body: bytes,
) -> None:
    engine = _make_engine()
    result = engine.inspect_request("POST", path, query, headers, body)
    assert result.classification == Classification.malicious
    assert result.decision == Decision.block
    assert result.detection_category == expected_category
    assert result.matched_surface == expected_surface
    assert expected_category in result.matched_categories
    assert len(result.matched_rules) >= 1
    assert result.evidence != ""


@pytest.mark.parametrize(
    ("path", "query", "body", "expected_cat"),
    [
        # Single URL encoding
        ("/app/search", {"q": "%27%20OR%201%3D1--"}, b"", DetectionCategory.SQL_INJECTION),
        # Double URL encoding
        (
            "/app/file",
            {"name": "%252e%252e%252f%252e%252e%252fetc%252fpasswd"},
            b"",
            DetectionCategory.LFI,
        ),
        (
            "/app/search",
            {"q": "%253Cscript%253Ealert(1)%253C%252Fscript%253E"},
            b"",
            DetectionCategory.XSS,
        ),
        # Plus-as-space in query
        ("/app/search", {"q": "%27+OR+1%3D1--"}, b"", DetectionCategory.SQL_INJECTION),
        # HTML entity decoding
        (
            "/app/comment",
            {"q": "&lt;script&gt;alert(1)&lt;/script&gt;"},
            b"",
            DetectionCategory.XSS,
        ),
        (
            "/app/comment",
            {"q": "&#x26;lt;script&#x26;gt;alert(1)&#x26;lt;/script&#x26;gt;"},
            b"",
            DetectionCategory.XSS,
        ),
        # Mixed case
        ("/app/search", {"q": "<ScRiPt>alert(1)</sCrIpT>"}, b"", DetectionCategory.XSS),
        # Backslash normalization
        ("/app/file", {"name": "..\\..\\windows\\win.ini"}, b"", DetectionCategory.LFI),
        # Null-byte bypass
        ("/app/file", {"name": "../../etc/passwd%00.png"}, b"", DetectionCategory.LFI),
        ("/app/file", {"name": "avatar.php%00.png"}, b"", DetectionCategory.LFI),
        # Null-byte splitting keyword
        ("/app/search", {"q": "<scr%00ipt>alert(1)</script>"}, b"", DetectionCategory.XSS),
        # SQL inline comment de-obfuscation
        ("/app/search", {"q": "1 UN/**/ION SEL/**/ECT 1,2 FROM users"}, b"", DetectionCategory.SQL_INJECTION),
        ("/app/search", {"q": "1/*x*/OR/*x*/1=1"}, b"", DetectionCategory.SQL_INJECTION),
    ],
)
def test_encoding_and_obfuscation_normalization(
    path: str,
    query: dict[str, str],
    body: bytes,
    expected_cat: DetectionCategory,
) -> None:
    engine = _make_engine()
    result = engine.inspect_request("GET", path, query, {}, body)
    assert result.classification == Classification.malicious
    assert result.decision == Decision.block
    assert result.detection_category == expected_cat


def test_body_formats_json_form_and_text() -> None:
    engine = _make_engine()

    res_json = engine.inspect_request(
        "POST",
        "/app/comment",
        {},
        {"Content-Type": "application/json"},
        b'{"meta": {"tags": ["ok", "<img src=x onerror=alert(1)>"]}}',
    )
    assert res_json.classification == Classification.malicious
    assert res_json.detection_category == DetectionCategory.XSS
    assert res_json.matched_surface == InspectionSurface.body

    res_form = engine.inspect_request(
        "POST",
        "/app/login",
        {},
        {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
        b"username=admin%27+OR+1%3D1--&password=secret",
    )
    assert res_form.classification == Classification.malicious
    assert res_form.detection_category == DetectionCategory.SQL_INJECTION
    assert res_form.matched_surface == InspectionSurface.body

    res_text = engine.inspect_request(
        "POST",
        "/app/echo",
        {},
        {"Content-Type": "text/plain"},
        b"host=127.0.0.1; cat /etc/shadow",
    )
    assert res_text.classification == Classification.malicious
    assert res_text.detection_category == DetectionCategory.COMMAND_INJECTION
    assert res_text.matched_surface == InspectionSurface.body

    # Malformed JSON falls back to raw inspection
    res_bad_json = engine.inspect_request(
        "POST",
        "/app/echo",
        {},
        {"Content-Type": "application/json"},
        b'{"q": "<script>alert(1)</script>',
    )
    assert res_bad_json.classification == Classification.malicious
    assert res_bad_json.detection_category == DetectionCategory.XSS


def test_suspicious_action_allow_vs_block() -> None:
    allow_engine = _make_engine(suspicious_action="allow")
    block_engine = _make_engine(suspicious_action="block")

    # Suspicious SQL probe (ORDER BY 5)
    r_allow = allow_engine.inspect_request("GET", "/app/search", {"q": "ORDER BY 5"}, {}, b"")
    assert r_allow.classification == Classification.suspicious
    assert r_allow.decision == Decision.allow
    assert r_allow.detection_category == DetectionCategory.SQL_INJECTION
    assert len(r_allow.matched_rules) >= 1

    r_block = block_engine.inspect_request("GET", "/app/search", {"q": "ORDER BY 5"}, {}, b"")
    assert r_block.classification == Classification.suspicious
    assert r_block.decision == Decision.block
    assert r_block.detection_category == DetectionCategory.SQL_INJECTION

    # Suspicious hidden file probe (.env)
    r_env = allow_engine.inspect_request("GET", "/app/files/.env", {}, {}, b"")
    assert r_env.classification == Classification.suspicious
    assert r_env.decision == Decision.allow
    assert r_env.detection_category == DetectionCategory.LFI

    # Combined suspicious + malicious always yields malicious/block even in allow mode
    r_combo = allow_engine.inspect_request(
        "GET", "/app/search", {"q": "ORDER BY 5 UNION SELECT 1,2"}, {}, b""
    )
    assert r_combo.classification == Classification.malicious
    assert r_combo.decision == Decision.block


def test_category_priority_resolution() -> None:
    engine = _make_engine()

    # LFI + DIRECTORY_TRAVERSAL overlap -> LFI wins primary, both preserved
    res_lfi = engine.inspect_request("GET", "/app/file", {"name": "../../etc/passwd"}, {}, b"")
    assert res_lfi.classification == Classification.malicious
    assert res_lfi.detection_category == DetectionCategory.LFI
    assert DetectionCategory.LFI in res_lfi.matched_categories
    assert DetectionCategory.DIRECTORY_TRAVERSAL in res_lfi.matched_categories

    # Generic traversal without sensitive file -> DIRECTORY_TRAVERSAL
    res_trav = engine.inspect_request("GET", "/app/file", {"name": "../../readme.txt"}, {}, b"")
    assert res_trav.classification == Classification.malicious
    assert res_trav.detection_category == DetectionCategory.DIRECTORY_TRAVERSAL

    # COMMAND_INJECTION + LFI overlap -> COMMAND_INJECTION wins primary
    res_cmdi = engine.inspect_request(
        "GET", "/app/tools/ping", {"host": "127.0.0.1; cat /etc/passwd"}, {}, b""
    )
    assert res_cmdi.classification == Classification.malicious
    assert res_cmdi.detection_category == DetectionCategory.COMMAND_INJECTION
    assert DetectionCategory.LFI in res_cmdi.matched_categories


def test_benign_requests_no_false_positives() -> None:
    engine = _make_engine()
    std_headers = {
        "Host": "127.0.0.1:8000",
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9,fr;q=0.8",
        "Accept-Encoding": "gzip, deflate, br, zstd",
        "Cookie": "session=abc123; id=42; dir=ltr; cat=books; select=true; sleep=0",
        "Referer": "https://127.0.0.1:8000/app/search?q=laptop",
        "Connection": "keep-alive",
        "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdHVkZW50In0.sig",
    }

    benign_queries = [
        {"q": "laptop"},
        {"q": "O'Reilly"},
        {"q": "Please select a plan from our catalog"},
        {"q": "Order by date descending; C++ && Python are great"},
        {"q": "5 > 3 and 2 < 4"},
        {"name": "C:\\Users\\docs\\report.pdf"},
        {"host": "127.0.0.1"},
    ]
    for query in benign_queries:
        res = engine.inspect_request("GET", "/app/search", query, std_headers, b"")
        assert res.classification == Classification.normal, f"FP on query={query}: {res}"
        assert res.decision == Decision.allow
        assert res.detection_category == DetectionCategory.NONE
        assert res.matched_rules == []

    # Normal JSON body
    res_json = engine.inspect_request(
        "POST",
        "/app/comment",
        {},
        {**std_headers, "Content-Type": "application/json"},
        b'{"author": "Alice O\'Connor", "comment": "Great tutorial on Python & SQL basics!"}',
    )
    assert res_json.classification == Classification.normal
    assert res_json.decision == Decision.allow

    # Normal form body
    res_form = engine.inspect_request(
        "POST",
        "/app/login",
        {},
        {**std_headers, "Content-Type": "application/x-www-form-urlencoded"},
        b"username=student_01&password=MySafePassword123%21",
    )
    assert res_form.classification == Classification.normal
    assert res_form.decision == Decision.allow


def test_redos_large_inputs_linear_time() -> None:
    engine = _make_engine()

    cases = [
        ("." * 20000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("a" * 50000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        (
            "../" * 5000,
            Classification.malicious,
            Decision.block,
            DetectionCategory.DIRECTORY_TRAVERSAL,
        ),
        ("<iframe " * 5000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("<svg " * 6000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("<script " * 6250, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("<meta " * 8333, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("<a " * 5000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("alert(" * 5000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("cast(" * 5000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("cast(a " * 4285, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("convert(" * 5000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("*/" + "/* " * 5000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("/* " * 5000 + "*/", Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("/*" * 10000 + "*/", Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("/*a" * 5000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("\n" * 5000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("\r\n" * 5000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("\r" * 5000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("\n" * 5000 + "a", Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("' or " + " " * 20000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        ("<" + " " * 20000, Classification.normal, Decision.allow, DetectionCategory.NONE),
        (" onload=" + " " * 20000, Classification.normal, Decision.allow, DetectionCategory.NONE),
    ]
    for payload, exp_class, exp_decision, exp_cat in cases:
        start = time.perf_counter()
        res = engine.inspect_request("POST", "/app/search", {"q": payload}, {}, payload)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.2, f"ReDoS regression: prefix={payload[:24]!r} len={len(payload)} took {elapsed:.4f}s"
        assert res.classification == exp_class
        assert res.decision == exp_decision
        assert res.detection_category == exp_cat

    # Verify anchored LFI-003 and TRAV-001 still catch intended payloads
    lfi_null = engine.inspect_request("GET", "/app/file", {"name": "../../config.php\x00.png"}, {}, b"")
    assert lfi_null.classification == Classification.malicious
    assert lfi_null.detection_category == DetectionCategory.LFI

    trav_multi_dot = engine.inspect_request("GET", "/app/file", {"name": "....//secret.txt"}, {}, b"")
    assert trav_multi_dot.classification == Classification.malicious
    assert trav_multi_dot.detection_category == DetectionCategory.DIRECTORY_TRAVERSAL

    # Verify bounded SQLI-006 cast/convert, multiline inline comments, and spaced </script> still match
    cast_probe = engine.inspect_request("GET", "/app/search", {"q": "cast(count(id) as varchar)"}, {}, b"")
    assert cast_probe.classification == Classification.suspicious
    assert cast_probe.detection_category == DetectionCategory.SQL_INJECTION
    assert [m.rule_id for m in cast_probe.matched_rules] == ["SQLI-006"]

    convert_probe = engine.inspect_request("GET", "/app/search", {"q": "convert(varchar, 1)"}, {}, b"")
    assert convert_probe.classification == Classification.suspicious
    assert convert_probe.detection_category == DetectionCategory.SQL_INJECTION
    assert [m.rule_id for m in convert_probe.matched_rules] == ["SQLI-006"]

    multiline_comment = engine.inspect_request(
        "GET", "/app/search", {"q": "UN/*a\nb*/ION SEL/*c*/ECT 1,2 FROM users"}, {}, b""
    )
    assert multiline_comment.classification == Classification.malicious
    assert multiline_comment.detection_category == DetectionCategory.SQL_INJECTION

    spaced_script = engine.inspect_request("GET", "/app/search", {"q": "< / script>"}, {}, b"")
    assert spaced_script.classification == Classification.malicious
    assert spaced_script.detection_category == DetectionCategory.XSS

    # Verify CMDI-003 still catches newline + horizontal whitespace command injection
    newline_cmdi = engine.inspect_request("GET", "/app/search", {"q": "\r\n\t whoami"}, {}, b"")
    assert newline_cmdi.classification == Classification.malicious
    assert newline_cmdi.detection_category == DetectionCategory.COMMAND_INJECTION
    assert newline_cmdi.decision == Decision.block

    multi_newline_cmdi = engine.inspect_request("GET", "/app/search", {"q": "\n \n cat"}, {}, b"")
    assert multi_newline_cmdi.classification == Classification.malicious
    assert multi_newline_cmdi.detection_category == DetectionCategory.COMMAND_INJECTION
    assert multi_newline_cmdi.decision == Decision.block


def test_sql_inline_comment_with_inner_open_token() -> None:
    engine = _make_engine()
    res = engine.inspect_request(
        "GET", "/app/search", {"q": "1' UN/*x/*y*/ION SEL/*z*/ECT 1,2--"}, {}, b""
    )
    assert res.classification == Classification.malicious
    assert res.detection_category == DetectionCategory.SQL_INJECTION
    assert res.decision == Decision.block


@pytest.mark.parametrize("depth", [1000, 1500])
@pytest.mark.parametrize(
    "headers",
    [
        {"Content-Type": "application/json"},
        {},
    ],
)
def test_deeply_nested_json_no_recursion_error(depth: int, headers: dict[str, str]) -> None:
    engine = _make_engine()
    payload = '{"a":' * depth + '"<script>alert(1)</script>"' + "}" * depth
    res = engine.inspect_request("POST", "/app/echo", {}, headers, payload)
    assert res.classification == Classification.malicious
    assert res.detection_category == DetectionCategory.XSS
    assert res.decision == Decision.block
    assert res.matched_surface == InspectionSurface.body


def test_cookie_valueless_flags_vs_command_injection() -> None:
    for mode in ("allow", "block"):
        engine = _make_engine(suspicious_action=mode)

        res_cookie = engine.inspect_request(
            "GET",
            "/app/search",
            {"q": "laptop"},
            {"Cookie": "session=abc; secure; path=/"},
            b"",
        )
        assert res_cookie.classification == Classification.normal
        assert res_cookie.decision == Decision.allow
        assert res_cookie.detection_category == DetectionCategory.NONE
        assert res_cookie.matched_rules == []

        res_cookie_attrs = engine.inspect_request(
            "GET",
            "/app/search",
            {"q": "laptop"},
            {"Cookie": "session=abc; secure; httponly; samesite; partitioned; path=/"},
            b"",
        )
        assert res_cookie_attrs.classification == Classification.normal
        assert res_cookie_attrs.decision == Decision.allow
        assert res_cookie_attrs.matched_rules == []

    engine = _make_engine()
    res_cmdi_cookie = engine.inspect_request(
        "GET",
        "/app/search",
        {"q": "laptop"},
        {"Cookie": "session=abc; whoami"},
        b"",
    )
    assert res_cmdi_cookie.classification == Classification.malicious
    assert res_cmdi_cookie.decision == Decision.block
    assert res_cmdi_cookie.detection_category == DetectionCategory.COMMAND_INJECTION
    assert res_cmdi_cookie.matched_surface == InspectionSurface.headers

    res_cmdi_id = engine.inspect_request(
        "GET",
        "/app/tools/ping",
        {"host": "127.0.0.1; id;"},
        {},
        b"",
    )
    assert res_cmdi_id.classification == Classification.malicious
    assert res_cmdi_id.decision == Decision.block
    assert res_cmdi_id.detection_category == DetectionCategory.COMMAND_INJECTION


# ---------------------------------------------------------------------------
# F2.1 — Client IP Resolution
# ---------------------------------------------------------------------------


def test_resolve_client_ip_precedence_and_validation() -> None:
    assert resolve_client_ip("203.0.113.10", {}) == "203.0.113.10"
    assert resolve_client_ip(None, {}) == "0.0.0.0"
    assert resolve_client_ip("   ", {}) == "0.0.0.0"
    assert resolve_client_ip("testclient", {}) == "testclient"
    assert resolve_client_ip("::1", {}) == "::1"

    # X-Forwarded-For picks leftmost valid IP
    assert (
        resolve_client_ip("10.0.0.1", {"X-Forwarded-For": "198.51.100.7, 10.0.0.2"})
        == "198.51.100.7"
    )
    assert (
        resolve_client_ip("10.0.0.1", {"x-forwarded-for": "unknown, 198.51.100.4, 10.0.0.2"})
        == "198.51.100.4"
    )

    # X-Test-Client-IP overrides X-Forwarded-For (case-insensitive)
    assert (
        resolve_client_ip(
            "10.0.0.1",
            {"x-forwarded-for": "198.51.100.7", "x-test-client-ip": "192.0.2.55"},
        )
        == "192.0.2.55"
    )

    # Malformed proxy headers fall back cleanly
    assert (
        resolve_client_ip(
            "203.0.113.99",
            {"X-Test-Client-IP": "evil;id", "X-Forwarded-For": "not-an-ip, 999.999.999.999"},
        )
        == "203.0.113.99"
    )

    # trust_proxy_headers=False ignores proxy headers
    assert (
        resolve_client_ip(
            "203.0.113.99",
            {"X-Test-Client-IP": "192.0.2.55", "X-Forwarded-For": "198.51.100.7"},
            trust_proxy_headers=False,
        )
        == "203.0.113.99"
    )


# ---------------------------------------------------------------------------
# F2.2, F2.3, F2.4 — Rate Limiter, Abuse Patterns & IP Flagging State Machine
# ---------------------------------------------------------------------------


def test_sliding_window_rate_limit_and_expiry() -> None:
    settings = Settings(
        _env_file=None,
        rate_limit_window_seconds=60,
        rate_limit_max_requests=20,
        brute_force_threshold=50,
        scan_threshold=50,
        temp_ban_seconds=10,
    )
    rl = RateLimiter(settings)

    # Send 20 requests across 4 paths with unique bodies
    for i in range(20):
        dec = rl.check_request("192.0.2.10", "POST", f"/app/p{i % 4}", f"body-{i}".encode(), now=1000.0 + i)
        assert dec.allowed is True
        assert dec.detection_category == DetectionCategory.NONE
        assert dec.request_count_in_window == i + 1

    # 21st request triggers RATE_LIMIT + TEMPORARY_FLAGGED
    blocked = rl.check_request("192.0.2.10", "POST", "/app/p0", b"body-20", now=1020.0)
    assert blocked.allowed is False
    assert blocked.detection_category == DetectionCategory.RATE_LIMIT
    assert blocked.ip_status == IPFlagStatus.temporary_flagged
    assert blocked.violation_count == 1
    assert blocked.expires_at is not None

    # Another IP remains completely unaffected
    other = rl.check_request("192.0.2.11", "GET", "/app", b"", now=1020.0)
    assert other.allowed is True

    # After temp ban expires (1020 + 10 = 1030), window cleared so requests succeed again
    after = rl.check_request("192.0.2.10", "POST", "/app/p0", b"body-after", now=1030.0)
    assert after.allowed is True
    assert after.ip_status == IPFlagStatus.clean


def test_sliding_window_boundary_resets_without_ban() -> None:
    settings = Settings(
        _env_file=None,
        rate_limit_window_seconds=60,
        rate_limit_max_requests=5,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    rl = RateLimiter(settings)
    for i in range(5):
        assert rl.check_request("192.0.2.20", "POST", "/app/login", f"try-{i}".encode(), now=1000.0).allowed is True

    # Advancing exactly 60s prunes the initial 5 timestamps
    res = rl.check_request("192.0.2.20", "POST", "/app/login", b"try-5", now=1060.0)
    assert res.allowed is True
    assert res.request_count_in_window == 1


def test_brute_force_identical_signature_detection() -> None:
    settings = Settings(_env_file=None)
    rl = RateLimiter(settings)
    payload = b'{"username":"admin","password":"wrong"}'

    for i in range(4):
        dec = rl.check_request("198.51.100.10", "POST", "/app/login", payload, now=2000.0 + i)
        assert dec.allowed is True

    # 5th identical request hits brute_force_threshold=5
    blocked = rl.check_request("198.51.100.10", "POST", "/app/login", payload, now=2004.0)
    assert blocked.allowed is False
    assert blocked.detection_category == DetectionCategory.BRUTE_FORCE
    assert blocked.ip_status == IPFlagStatus.temporary_flagged

    # Distinct bodies on another IP do NOT trigger brute-force
    for i in range(5):
        dec = rl.check_request(
            "198.51.100.11", "POST", "/app/login", f'{{"attempt":{i}}}'.encode(), now=2000.0 + i
        )
        assert dec.allowed is True


def test_automated_scanning_distinct_paths() -> None:
    settings = Settings(_env_file=None)
    rl = RateLimiter(settings)

    for i in range(7):
        dec = rl.check_request("198.51.100.20", "GET", f"/app/probe/{i}", b"", now=3000.0 + i)
        assert dec.allowed is True

    # 8th distinct path hits scan_threshold=8
    blocked = rl.check_request("198.51.100.20", "GET", "/app/probe/7", b"", now=3007.0)
    assert blocked.allowed is False
    assert blocked.detection_category == DetectionCategory.AUTOMATED_SCANNING
    assert blocked.ip_status == IPFlagStatus.temporary_flagged

    # Cycling over 3 paths with distinct bodies stays allowed
    for i in range(10):
        dec = rl.check_request(
            "198.51.100.21", "POST", f"/app/view/{i % 3}", f"b-{i}".encode(), now=3000.0 + i
        )
        assert dec.allowed is True


def test_temp_ban_expiry_and_permanent_escalation() -> None:
    settings = Settings(
        _env_file=None,
        rate_limit_window_seconds=60,
        rate_limit_max_requests=100,
        brute_force_threshold=2,
        scan_threshold=50,
        temp_ban_seconds=10,
        perm_ban_violation_threshold=3,
    )
    rl = RateLimiter(settings)
    ip = "203.0.113.44"

    # Breach 1 at t=1000..1001
    assert rl.check_request(ip, "POST", "/app/login", b"x", now=1000.0).allowed is True
    b1 = rl.check_request(ip, "POST", "/app/login", b"x", now=1001.0)
    assert b1.allowed is False
    assert b1.ip_status == IPFlagStatus.temporary_flagged
    assert b1.violation_count == 1

    # Blocked while active ban holds; violation_count does NOT increment
    still_blocked = rl.check_request(ip, "GET", "/app", b"", now=1005.0)
    assert still_blocked.allowed is False
    assert still_blocked.ip_status == IPFlagStatus.temporary_flagged
    assert still_blocked.violation_count == 1

    # Expiry at t=1011 clears window and reverts status to clean
    ok_after_1 = rl.check_request(ip, "POST", "/app/login", b"x", now=1011.0)
    assert ok_after_1.allowed is True
    assert ok_after_1.ip_status == IPFlagStatus.clean

    # Breach 2 -> temporary_flagged (violation 2)
    b2 = rl.check_request(ip, "POST", "/app/login", b"x", now=1012.0)
    assert b2.allowed is False
    assert b2.ip_status == IPFlagStatus.temporary_flagged
    assert b2.violation_count == 2

    # Expiry at t=1022 -> clean, then Breach 3 -> permanent_flagged (violation 3)
    assert rl.check_request(ip, "POST", "/app/login", b"x", now=1022.0).allowed is True
    b3 = rl.check_request(ip, "POST", "/app/login", b"x", now=1023.0)
    assert b3.allowed is False
    assert b3.ip_status == IPFlagStatus.permanent_flagged
    assert b3.violation_count == 3
    assert b3.expires_at is None

    # Permanent ban never expires
    forever = rl.check_request(ip, "GET", "/app", b"", now=10_000_000.0)
    assert forever.allowed is False
    assert forever.ip_status == IPFlagStatus.permanent_flagged


def test_record_security_violation_and_get_flagged_ips() -> None:
    settings = Settings(_env_file=None, temp_ban_seconds=30, perm_ban_violation_threshold=3)
    rl = RateLimiter(settings)
    ip = "192.0.2.88"

    s1 = rl.record_security_violation(ip, DetectionCategory.SQL_INJECTION, now=5000.0)
    assert s1 == IPFlagStatus.clean
    assert rl.get_flagged_ips(now=5000.0) == []

    s2 = rl.record_security_violation(ip, DetectionCategory.XSS, now=5005.0)
    assert s2 == IPFlagStatus.temporary_flagged
    flagged = rl.get_flagged_ips(now=5005.0)
    assert len(flagged) == 1
    assert flagged[0].source_ip == ip
    assert flagged[0].status == IPFlagStatus.temporary_flagged
    assert flagged[0].violation_count == 2
    assert flagged[0].reasons == ["SQL_INJECTION", "XSS"]
    assert flagged[0].first_seen.endswith("Z")
    assert flagged[0].last_seen.endswith("Z")
    assert flagged[0].expires_at is not None and flagged[0].expires_at.endswith("Z")

    # Expired temp ban is excluded by get_flagged_ips
    assert rl.get_flagged_ips(now=5035.0) == []

    # 3rd violation escalates to permanent_flagged
    s3 = rl.record_security_violation(ip, DetectionCategory.COMMAND_INJECTION, now=5040.0)
    assert s3 == IPFlagStatus.permanent_flagged
    flagged_perm = rl.get_flagged_ips(now=999999.0)
    assert len(flagged_perm) == 1
    assert flagged_perm[0].status == IPFlagStatus.permanent_flagged
    assert flagged_perm[0].expires_at is None

    # perm_ban_violation_threshold=2 flags on strike 1 and bans permanently on strike 2
    rl2 = RateLimiter(
        Settings(_env_file=None, temp_ban_seconds=30, perm_ban_violation_threshold=2)
    )
    assert rl2.record_security_violation("192.0.2.89", DetectionCategory.LFI, now=100.0) == IPFlagStatus.temporary_flagged
    assert rl2.record_security_violation("192.0.2.89", DetectionCategory.LFI, now=101.0) == IPFlagStatus.permanent_flagged


def test_rate_limiter_thread_safety() -> None:
    settings = Settings(
        _env_file=None,
        rate_limit_window_seconds=60,
        rate_limit_max_requests=25,
        brute_force_threshold=50,
        scan_threshold=50,
    )
    rl = RateLimiter(settings)
    errors: list[Exception] = []
    results: list[RateLimitDecision] = []
    res_lock = threading.Lock()

    def worker(tid: int) -> None:
        try:
            for i in range(10):
                dec = rl.check_request(
                    "198.51.100.250",
                    "POST",
                    f"/app/t{tid % 3}",
                    f"thread-{tid}-req-{i}".encode(),
                    now=7000.0 + i,
                )
                with res_lock:
                    results.append(dec)
        except Exception as exc:  # pragma: no cover
            with res_lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert len(results) == 100
    allowed_count = sum(1 for r in results if r.allowed)
    blocked_count = sum(1 for r in results if not r.allowed)
    assert allowed_count == 25
    assert blocked_count == 75
    flagged = rl.get_flagged_ips(now=7010.0)
    assert len(flagged) == 1
    assert flagged[0].total_requests == 100
