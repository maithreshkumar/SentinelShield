from __future__ import annotations

import json
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml
from prometheus_client import CollectorRegistry
from prometheus_client.parser import text_string_to_metric_families

from sentinelshield.metrics import MetricsRegistry
from sentinelshield.models import (
    AlertEvent,
    Classification,
    Decision,
    DetectionCategory,
    FlaggedIPState,
    InspectionSurface,
    IPFlagStatus,
    SecurityEvent,
)
from sentinelshield.storage import SecurityRepository

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_event(
    event_id: str,
    timestamp: str,
    *,
    source_ip: str = "192.0.2.10",
    method: str = "GET",
    path: str = "/app/search",
    query_string: str = "q=hello",
    classification: Classification = Classification.normal,
    detection_category: DetectionCategory = DetectionCategory.NONE,
    matched_categories: list[DetectionCategory] | None = None,
    matched_rules: list[str] | None = None,
    matched_surface: InspectionSurface = InspectionSurface.none,
    decision: Decision = Decision.allow,
    status_code: int = 200,
    evidence: str = "",
    ip_status: IPFlagStatus = IPFlagStatus.clean,
    alert_id: str | None = None,
) -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        timestamp=timestamp,
        source_ip=source_ip,
        method=method,
        path=path,
        query_string=query_string,
        classification=classification,
        detection_category=detection_category,
        matched_categories=matched_categories or [],
        matched_rules=matched_rules or [],
        matched_surface=matched_surface,
        decision=decision,
        status_code=status_code,
        evidence=evidence,
        ip_status=ip_status,
        alert_id=alert_id,
    )


def _extract_promql_metrics_and_labels(expr: str) -> tuple[set[str], set[str]]:
    metrics = set(re.findall(r"\bsentinelshield_[a-zA-Z0-9_]+\b", expr))
    labels: set[str] = set()
    for selector_body in re.findall(r"\{([^}]*)\}", expr):
        for key in re.findall(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|!=|=~|!~)", selector_body):
            labels.add(key)
    for grouping_body in re.findall(r"\b(?:by|without)\s*\(([^)]*)\)", expr):
        for key in re.findall(r"[a-zA-Z_][a-zA-Z0-9_]*", grouping_body):
            labels.add(key)
    return metrics, labels


def _iter_panels(dashboard: dict[str, Any]) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []

    def _walk(items: list[dict[str, Any]]) -> None:
        for panel in items:
            if not isinstance(panel, dict):
                continue
            collected.append(panel)
            nested = panel.get("panels")
            if isinstance(nested, list):
                _walk(nested)

    _walk(dashboard.get("panels") or [])
    return collected


# ---------------------------------------------------------------------------
# Section 1: SecurityRepository (SQLite + JSONL)
# ---------------------------------------------------------------------------


@pytest.fixture
def tmp_path(
    tmp_path_factory: pytest.TempPathFactory, request: pytest.FixtureRequest
) -> Iterator[Path]:
    try:
        yield tmp_path_factory.mktemp(request.node.name[:32])
    except PermissionError:
        fallback = Path(tempfile.mkdtemp(prefix="sentinelshield_m2_"))
        try:
            yield fallback
        finally:
            shutil.rmtree(fallback, ignore_errors=True)


def test_storage_cold_start_creates_nested_dirs_and_zeroed_reads(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "db" / "sentinel.db"
    log_path = tmp_path / "nested" / "logs" / "events.jsonl"

    with SecurityRepository(db_path=db_path, log_path=log_path) as repo:
        assert db_path.exists()
        assert log_path.exists()
        assert repo.list_events() == []
        assert repo.list_alerts() == []
        assert repo.list_flagged_ips() == []
        stats = repo.get_stats()
        assert stats == {
            "total_requests": 0,
            "allowed_requests": 0,
            "blocked_requests": 0,
            "malicious_requests": 0,
            "suspicious_requests": 0,
            "flagged_ips_count": 0,
            "active_alerts_count": 0,
            "category_counts": {},
            "surface_counts": {},
            "traffic_trend": [],
        }


def test_storage_dual_persistence_and_special_chars_single_line_jsonl(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "s.db"
    log_path = tmp_path / "logs" / "events.jsonl"
    special_evidence = 'line1\r\n"quoted"\\slash\\ \u2028 🛡️ ' + ("X" * 10240)

    ev = _make_event(
        "ev-special-1",
        "2026-12-03T12:00:00Z",
        source_ip="203.0.113.42",
        method="POST",
        path="/app/echo",
        query_string="q=%27+OR+1%3D1--",
        classification=Classification.malicious,
        detection_category=DetectionCategory.SQL_INJECTION,
        matched_categories=[DetectionCategory.SQL_INJECTION, DetectionCategory.XSS],
        matched_rules=["SQLI-001", "XSS-002"],
        matched_surface=InspectionSurface.body,
        decision=Decision.block,
        status_code=403,
        evidence=special_evidence,
        ip_status=IPFlagStatus.temporary_flagged,
        alert_id="al-1",
    )

    with SecurityRepository(db_path=db_path, log_path=log_path) as repo:
        repo.record_event(ev)
        events = repo.list_events()
        assert len(events) == 1
        assert events[0]["event_id"] == "ev-special-1"
        assert events[0]["matched_categories"] == ["SQL_INJECTION", "XSS"]
        assert events[0]["matched_rules"] == ["SQLI-001", "XSS-002"]
        assert events[0]["evidence"] == special_evidence

    # Verify JSONL has exactly 1 line and parses cleanly to identical payload
    raw_lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(raw_lines) == 1
    jsonl_obj = json.loads(raw_lines[0])
    assert jsonl_obj == ev.model_dump(mode="json")

    # Verify direct SQLite row format matches E2E reader expectations
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        row = dict(conn.execute("SELECT * FROM security_events").fetchone())
        assert json.loads(row["matched_categories"]) == ["SQL_INJECTION", "XSS"]
        assert json.loads(row["matched_rules"]) == ["SQLI-001", "XSS-002"]
        assert row["status_code"] == 403
        assert row["alert_id"] == "al-1"
    finally:
        conn.close()


def test_storage_append_durability_across_restarts(tmp_path: Path) -> None:
    db_path = tmp_path / "s.db"
    log_path = tmp_path / "e.jsonl"

    with SecurityRepository(db_path=db_path, log_path=log_path) as r1:
        r1.record_event(_make_event("ev-1", "2026-12-03T12:00:01Z"))
        r1.record_event(_make_event("ev-2", "2026-12-03T12:00:02Z"))

    with SecurityRepository(db_path=db_path, log_path=log_path) as r2:
        r2.record_event(_make_event("ev-3", "2026-12-03T12:00:03Z"))
        events = r2.list_events()
        assert [e["event_id"] for e in events] == ["ev-3", "ev-2", "ev-1"]

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert [json.loads(ln)["event_id"] for ln in lines] == ["ev-1", "ev-2", "ev-3"]


def test_storage_alerts_and_flagged_ips_lifecycle(tmp_path: Path) -> None:
    db_path = tmp_path / "s.db"
    log_path = tmp_path / "e.jsonl"
    now = datetime(2026, 12, 3, 12, 10, 0, tzinfo=timezone.utc)

    with SecurityRepository(db_path=db_path, log_path=log_path) as repo:
        repo.record_alert(
            AlertEvent(
                alert_id="a1",
                timestamp="2026-12-03T12:01:00Z",
                source_ip="10.0.0.1",
                severity="high",
                category=DetectionCategory.SQL_INJECTION,
                decision=Decision.block,
                message="SQLi blocked",
                event_id="e1",
            )
        )
        repo.record_alert(
            AlertEvent(
                alert_id="a2",
                timestamp="2026-12-03T12:02:00Z",
                source_ip="10.0.0.2",
                severity="critical",
                category=DetectionCategory.RATE_LIMIT,
                decision=Decision.block,
                message="Flood blocked",
                event_id="e2",
            )
        )
        assert [a["alert_id"] for a in repo.list_alerts(limit=1)] == ["a2"]
        assert len(repo.list_alerts(limit=10)) == 2
        assert repo.list_alerts(limit=0) == []
        assert repo.list_alerts(limit=-5) == []

        # Active temporary, expired temporary, permanent, and transitioned-to-clean IPs
        repo.upsert_flagged_ip(
            FlaggedIPState(
                source_ip="10.0.0.10",
                status=IPFlagStatus.temporary_flagged,
                violation_count=1,
                total_requests=25,
                reasons=["RATE_LIMIT"],
                first_seen="2026-12-03T12:00:00Z",
                last_seen="2026-12-03T12:08:00Z",
                expires_at="2026-12-03T12:12:00Z",
            )
        )
        repo.upsert_flagged_ip(
            FlaggedIPState(
                source_ip="10.0.0.11",
                status=IPFlagStatus.temporary_flagged,
                violation_count=1,
                total_requests=10,
                reasons=["BRUTE_FORCE"],
                first_seen="2026-12-03T11:50:00Z",
                last_seen="2026-12-03T11:55:00Z",
                expires_at="2026-12-03T12:05:00Z",
            )
        )
        repo.upsert_flagged_ip(
            FlaggedIPState(
                source_ip="10.0.0.12",
                status=IPFlagStatus.temporary_flagged,
                violation_count=2,
                total_requests=30,
                reasons=["SQL_INJECTION"],
                first_seen="2026-12-03T12:00:00Z",
                last_seen="2026-12-03T12:05:00Z",
                expires_at="2026-12-03T12:15:00Z",
            )
        )
        # Escalate 10.0.0.12 to permanent_flagged via upsert
        repo.upsert_flagged_ip(
            FlaggedIPState(
                source_ip="10.0.0.12",
                status=IPFlagStatus.permanent_flagged,
                violation_count=3,
                total_requests=35,
                reasons=["SQL_INJECTION", "COMMAND_INJECTION"],
                first_seen="2026-12-03T12:00:00Z",
                last_seen="2026-12-03T12:09:00Z",
                expires_at=None,
            )
        )
        # Transition 10.0.0.13 to clean
        repo.upsert_flagged_ip(
            FlaggedIPState(
                source_ip="10.0.0.13",
                status=IPFlagStatus.clean,
                violation_count=0,
                total_requests=5,
                reasons=[],
                first_seen="2026-12-03T12:00:00Z",
                last_seen="2026-12-03T12:01:00Z",
                expires_at=None,
            )
        )

        active = repo.list_flagged_ips(now=now)
        assert [ip["source_ip"] for ip in active] == ["10.0.0.12", "10.0.0.10"]
        assert active[0]["reasons"] == ["SQL_INJECTION", "COMMAND_INJECTION"]
        assert len(repo.list_flagged_ips(include_clean=True, now=now)) == 4


def test_storage_filtering_limits_and_windowed_stats(tmp_path: Path) -> None:
    db_path = tmp_path / "s.db"
    log_path = tmp_path / "e.jsonl"
    now = datetime(2026, 12, 3, 12, 30, 0, tzinfo=timezone.utc)

    with SecurityRepository(db_path=db_path, log_path=log_path) as repo:
        # Out-of-window event (older than 60m)
        repo.record_event(_make_event("old-1", "2026-12-03T11:00:00Z"))
        # Mixed timestamp precision inside window
        repo.record_event(_make_event("ok-1", "2026-12-03T12:10:00Z"))
        repo.record_event(
            _make_event(
                "susp-1",
                "2026-12-03T12:10:30.123456Z",
                classification=Classification.suspicious,
                detection_category=DetectionCategory.LFI,
                matched_categories=[DetectionCategory.LFI],
                matched_rules=["LFI-001"],
                matched_surface=InspectionSurface.query,
                decision=Decision.allow,
                status_code=200,
                alert_id="a-susp",
            )
        )
        repo.record_event(
            _make_event(
                "mal-1",
                "2026-12-03T12:11:15Z",
                classification=Classification.malicious,
                detection_category=DetectionCategory.SQL_INJECTION,
                matched_categories=[DetectionCategory.SQL_INJECTION],
                matched_rules=["SQLI-001"],
                matched_surface=InspectionSurface.query,
                decision=Decision.block,
                status_code=403,
                alert_id="a-mal",
            )
        )
        repo.record_event(
            _make_event(
                "rl-1",
                "2026-12-03T12:11:45Z",
                classification=Classification.malicious,
                detection_category=DetectionCategory.RATE_LIMIT,
                matched_categories=[DetectionCategory.RATE_LIMIT],
                matched_rules=[],
                matched_surface=InspectionSurface.rate_limiter,
                decision=Decision.block,
                status_code=429,
                ip_status=IPFlagStatus.temporary_flagged,
                alert_id="a-rl",
            )
        )

        # Alerts (one old, two active)
        for aid, ts in (
            ("a-old", "2026-12-03T11:15:00Z"),
            ("a-mal", "2026-12-03T12:11:15Z"),
            ("a-rl", "2026-12-03T12:11:45Z"),
        ):
            repo.record_alert(
                AlertEvent(
                    alert_id=aid,
                    timestamp=ts,
                    source_ip="192.0.2.10",
                    severity="high",
                    category=DetectionCategory.SQL_INJECTION,
                    decision=Decision.block,
                    message="alert",
                )
            )

        repo.upsert_flagged_ip(
            FlaggedIPState(
                source_ip="192.0.2.10",
                status=IPFlagStatus.temporary_flagged,
                violation_count=1,
                total_requests=5,
                reasons=["RATE_LIMIT"],
                first_seen="2026-12-03T12:10:00Z",
                last_seen="2026-12-03T12:11:45Z",
                expires_at=(now + timedelta(minutes=2)).isoformat().replace("+00:00", "Z"),
            )
        )

        # Filtering and limit guards
        assert repo.list_events(limit=0) == []
        assert repo.list_events(limit=-1) == []
        assert repo.list_events(decision="invalid_dec") == []
        assert repo.list_events(category="NON_EXISTENT") == []
        blocked_sqli = repo.list_events(decision="block", category="SQL_INJECTION")
        assert [e["event_id"] for e in blocked_sqli] == ["mal-1"]

        stats = repo.get_stats(window_minutes=60, now=now)
        assert stats["total_requests"] == 4
        assert stats["allowed_requests"] == 2
        assert stats["blocked_requests"] == 2
        assert stats["malicious_requests"] == 2
        assert stats["suspicious_requests"] == 1
        assert stats["flagged_ips_count"] == 1
        assert stats["active_alerts_count"] == 2
        assert stats["category_counts"] == {"LFI": 1, "SQL_INJECTION": 1, "RATE_LIMIT": 1}
        assert stats["surface_counts"] == {"query": 2, "rate_limiter": 1}
        assert stats["traffic_trend"] == [
            {
                "bucket": "2026-12-03T12:10:00Z",
                "total": 2,
                "allowed": 2,
                "blocked": 0,
                "malicious": 0,
            },
            {
                "bucket": "2026-12-03T12:11:00Z",
                "total": 2,
                "allowed": 0,
                "blocked": 2,
                "malicious": 2,
            },
        ]

        all_time_stats = repo.get_stats(window_minutes=0, now=now)
        assert all_time_stats["total_requests"] == 5
        assert all_time_stats["active_alerts_count"] == 3


def test_storage_concurrent_thread_safety(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.db"
    log_path = tmp_path / "concurrent.jsonl"
    total_workers = 24

    with SecurityRepository(db_path=db_path, log_path=log_path) as repo:
        def _worker(idx: int) -> None:
            ts = f"2026-12-03T12:20:{idx % 60:02d}Z"
            ip = f"198.51.100.{(idx % 6) + 1}"
            ev = _make_event(
                f"ev-{idx}",
                ts,
                source_ip=ip,
                classification=Classification.malicious,
                detection_category=DetectionCategory.XSS,
                matched_categories=[DetectionCategory.XSS],
                matched_rules=["XSS-001"],
                matched_surface=InspectionSurface.query,
                decision=Decision.block,
                status_code=403,
                alert_id=f"al-{idx}",
            )
            repo.record_event(ev)
            repo.record_alert(
                AlertEvent(
                    alert_id=f"al-{idx}",
                    timestamp=ts,
                    source_ip=ip,
                    severity="high",
                    category=DetectionCategory.XSS,
                    decision=Decision.block,
                    message=f"Alert {idx}",
                    event_id=f"ev-{idx}",
                )
            )
            repo.upsert_flagged_ip(
                FlaggedIPState(
                    source_ip=ip,
                    status=IPFlagStatus.temporary_flagged,
                    violation_count=1,
                    total_requests=idx + 1,
                    reasons=["XSS"],
                    first_seen=ts,
                    last_seen=ts,
                    expires_at="2026-12-03T12:25:00Z",
                )
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_worker, range(total_workers)))

        assert len(repo.list_events(limit=100)) == total_workers
        assert len(repo.list_alerts(limit=100)) == total_workers
        assert len(repo.list_flagged_ips(now=datetime(2026, 12, 3, 12, 21, 0, tzinfo=timezone.utc))) == 6

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == total_workers
    for ln in lines:
        assert isinstance(json.loads(ln), dict)


def test_storage_chronological_ordering_mixed_precision_and_offsets(tmp_path: Path) -> None:
    db_path = tmp_path / "order.db"
    log_path = tmp_path / "order.jsonl"

    event_specs = [
        ("ev-tie-first", "2026-12-03T11:59:59Z"),
        ("ev-tie-second", "2026-12-03T11:59:59+00:00"),
        ("ev-older-z", "2026-12-03T12:00:00Z"),
        ("ev-newer-ms-z", "2026-12-03T12:00:00.500000Z"),
        ("ev-mid-plus02", "2026-12-03T14:00:00.250000+02:00"),
        ("ev-mid-plus00", "2026-12-03T12:00:00.125000+00:00"),
    ]
    expected_event_order = [
        "ev-newer-ms-z",
        "ev-mid-plus02",
        "ev-mid-plus00",
        "ev-older-z",
        "ev-tie-second",
        "ev-tie-first",
    ]

    alert_specs = [
        ("al-tie-first", "2026-12-03T11:59:59Z"),
        ("al-tie-second", "2026-12-03T11:59:59+00:00"),
        ("al-older-z", "2026-12-03T12:00:00Z"),
        ("al-newer-ms-z", "2026-12-03T12:00:00.500000Z"),
        ("al-mid-plus02", "2026-12-03T14:00:00.250000+02:00"),
        ("al-mid-plus00", "2026-12-03T12:00:00.125000+00:00"),
    ]
    expected_alert_order = [
        "al-newer-ms-z",
        "al-mid-plus02",
        "al-mid-plus00",
        "al-older-z",
        "al-tie-second",
        "al-tie-first",
    ]

    with SecurityRepository(db_path=db_path, log_path=log_path) as repo:
        for eid, ts in event_specs:
            repo.record_event(_make_event(eid, ts))

        for aid, ts in alert_specs:
            repo.record_alert(
                AlertEvent(
                    alert_id=aid,
                    timestamp=ts,
                    source_ip="192.0.2.10",
                    severity="high",
                    category=DetectionCategory.SQL_INJECTION,
                    decision=Decision.block,
                    message=f"alert {aid}",
                    event_id="ev-older-z",
                )
            )

        assert [e["event_id"] for e in repo.list_events(limit=1)] == ["ev-newer-ms-z"]
        assert [e["event_id"] for e in repo.list_events(limit=2)] == [
            "ev-newer-ms-z",
            "ev-mid-plus02",
        ]
        all_events = repo.list_events(limit=100)
        assert [e["event_id"] for e in all_events] == expected_event_order
        assert "rowid" not in all_events[0]
        assert len(all_events[0]) == 16
        assert {e["event_id"]: e["timestamp"] for e in all_events} == dict(event_specs)

        assert [a["alert_id"] for a in repo.list_alerts(limit=1)] == ["al-newer-ms-z"]
        assert [a["alert_id"] for a in repo.list_alerts(limit=2)] == [
            "al-newer-ms-z",
            "al-mid-plus02",
        ]
        all_alerts = repo.list_alerts(limit=50)
        assert [a["alert_id"] for a in all_alerts] == expected_alert_order
        assert "rowid" not in all_alerts[0]
        assert len(all_alerts[0]) == 8
        assert {a["alert_id"]: a["timestamp"] for a in all_alerts} == dict(alert_specs)


def test_storage_nel_and_unicode_line_separators_splitlines_jsonl(tmp_path: Path) -> None:
    db_path = tmp_path / "nel.db"
    log_path = tmp_path / "nel.jsonl"

    events = [
        _make_event("ev-before", "2026-12-03T12:00:00Z", evidence="clean"),
        _make_event(
            "ev-nel",
            "2026-12-03T12:00:01Z",
            evidence="before_nel\u0085after_nel\u2028ls\u2029ps\r\ncrlf",
        ),
        _make_event("ev-after", "2026-12-03T12:00:02Z", evidence="trailing\u0085"),
    ]

    with SecurityRepository(db_path=db_path, log_path=log_path) as repo:
        for ev in events:
            repo.record_event(ev)

    raw_lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(raw_lines) == len(events)
    parsed = [json.loads(line) for line in raw_lines]
    assert parsed == [ev.model_dump(mode="json") for ev in events]


def test_storage_list_events_accepts_str_enum_filters(tmp_path: Path) -> None:
    db_path = tmp_path / "enum_filter.db"
    log_path = tmp_path / "enum_filter.jsonl"

    with SecurityRepository(db_path=db_path, log_path=log_path) as repo:
        repo.record_event(
            _make_event(
                "ev-allow-none",
                "2026-12-03T12:00:00Z",
                classification=Classification.normal,
                detection_category=DetectionCategory.NONE,
                matched_surface=InspectionSurface.none,
                decision=Decision.allow,
                status_code=200,
            )
        )
        repo.record_event(
            _make_event(
                "ev-allow-sqli-suspicious",
                "2026-12-03T12:00:01Z",
                classification=Classification.suspicious,
                detection_category=DetectionCategory.SQL_INJECTION,
                matched_categories=[DetectionCategory.SQL_INJECTION],
                matched_rules=["SQLI-SUSP"],
                matched_surface=InspectionSurface.query,
                decision=Decision.allow,
                status_code=200,
            )
        )
        repo.record_event(
            _make_event(
                "ev-block-sqli",
                "2026-12-03T12:00:02Z",
                classification=Classification.malicious,
                detection_category=DetectionCategory.SQL_INJECTION,
                matched_categories=[DetectionCategory.SQL_INJECTION],
                matched_rules=["SQLI-001"],
                matched_surface=InspectionSurface.query,
                decision=Decision.block,
                status_code=403,
            )
        )
        repo.record_event(
            _make_event(
                "ev-block-xss",
                "2026-12-03T12:00:03Z",
                classification=Classification.malicious,
                detection_category=DetectionCategory.XSS,
                matched_categories=[DetectionCategory.XSS],
                matched_rules=["XSS-001"],
                matched_surface=InspectionSurface.body,
                decision=Decision.block,
                status_code=403,
            )
        )

        assert [e["event_id"] for e in repo.list_events(decision=Decision.block)] == [
            "ev-block-xss",
            "ev-block-sqli",
        ]
        assert [e["event_id"] for e in repo.list_events(decision=Decision.allow)] == [
            "ev-allow-sqli-suspicious",
            "ev-allow-none",
        ]
        assert [
            e["event_id"] for e in repo.list_events(category=DetectionCategory.SQL_INJECTION)
        ] == [
            "ev-block-sqli",
            "ev-allow-sqli-suspicious",
        ]
        assert [
            e["event_id"]
            for e in repo.list_events(
                decision=Decision.block, category=DetectionCategory.SQL_INJECTION
            )
        ] == ["ev-block-sqli"]
        assert repo.list_events(
            decision=Decision.block, category=DetectionCategory.COMMAND_INJECTION
        ) == []


def test_storage_lowercase_z_timestamps_parse_sort_and_aggregate(tmp_path: Path) -> None:
    db_path = tmp_path / "lower_z.db"
    log_path = tmp_path / "lower_z.jsonl"
    now = datetime(2026, 12, 3, 13, 15, 0, tzinfo=timezone.utc)

    with SecurityRepository(db_path=db_path, log_path=log_path) as repo:
        repo.record_event(
            _make_event(
                "ev-old-lower-z",
                "2026-12-03T11:30:00z",
                classification=Classification.normal,
                detection_category=DetectionCategory.NONE,
                matched_surface=InspectionSurface.none,
                decision=Decision.allow,
                status_code=200,
            )
        )
        repo.record_event(
            _make_event(
                "ev-mid-lower-z",
                "2026-12-03T12:59:59z",
                classification=Classification.malicious,
                detection_category=DetectionCategory.SQL_INJECTION,
                matched_categories=[DetectionCategory.SQL_INJECTION],
                matched_rules=["SQLI-001"],
                matched_surface=InspectionSurface.query,
                decision=Decision.block,
                status_code=403,
            )
        )
        repo.record_event(
            _make_event(
                "ev-newest-lower-z-ms",
                "2026-12-03T12:59:59.500000z",
                classification=Classification.malicious,
                detection_category=DetectionCategory.XSS,
                matched_categories=[DetectionCategory.XSS],
                matched_rules=["XSS-001"],
                matched_surface=InspectionSurface.body,
                decision=Decision.block,
                status_code=403,
            )
        )
        repo.record_event(
            _make_event(
                "ev-between-upper-z",
                "2026-12-03T12:59:59.250000Z",
                classification=Classification.normal,
                detection_category=DetectionCategory.NONE,
                matched_surface=InspectionSurface.none,
                decision=Decision.allow,
                status_code=200,
            )
        )

        repo.record_alert(
            AlertEvent(
                alert_id="al-old-lower-z",
                timestamp="2026-12-03T11:30:00z",
                source_ip="192.0.2.10",
                severity="high",
                category=DetectionCategory.SQL_INJECTION,
                decision=Decision.block,
                message="old alert",
                event_id="ev-old-lower-z",
            )
        )
        repo.record_alert(
            AlertEvent(
                alert_id="al-mid-lower-z",
                timestamp="2026-12-03T12:59:59z",
                source_ip="192.0.2.10",
                severity="high",
                category=DetectionCategory.SQL_INJECTION,
                decision=Decision.block,
                message="mid alert",
                event_id="ev-mid-lower-z",
            )
        )
        repo.record_alert(
            AlertEvent(
                alert_id="al-newest-lower-z-ms",
                timestamp="2026-12-03T12:59:59.500000z",
                source_ip="192.0.2.10",
                severity="critical",
                category=DetectionCategory.XSS,
                decision=Decision.block,
                message="newest alert",
                event_id="ev-newest-lower-z-ms",
            )
        )

        assert [e["event_id"] for e in repo.list_events(limit=10)] == [
            "ev-newest-lower-z-ms",
            "ev-between-upper-z",
            "ev-mid-lower-z",
            "ev-old-lower-z",
        ]
        assert [a["alert_id"] for a in repo.list_alerts(limit=10)] == [
            "al-newest-lower-z-ms",
            "al-mid-lower-z",
            "al-old-lower-z",
        ]

        stats = repo.get_stats(window_minutes=60, now=now)
        assert stats["total_requests"] == 3
        assert stats["allowed_requests"] == 1
        assert stats["blocked_requests"] == 2
        assert stats["malicious_requests"] == 2
        assert stats["active_alerts_count"] == 2
        assert stats["category_counts"] == {"SQL_INJECTION": 1, "XSS": 1}
        assert stats["surface_counts"] == {"query": 1, "body": 1}
        assert stats["traffic_trend"] == [
            {
                "bucket": "2026-12-03T12:59:00Z",
                "total": 3,
                "allowed": 1,
                "blocked": 2,
                "malicious": 2,
            }
        ]


# ---------------------------------------------------------------------------
# Section 2: MetricsRegistry
# ---------------------------------------------------------------------------


def test_metrics_registry_isolation_and_custom_registry() -> None:
    m1 = MetricsRegistry()
    m2 = MetricsRegistry()
    assert m1.registry is not m2.registry

    custom = CollectorRegistry(auto_describe=True)
    m3 = MetricsRegistry(registry=custom)
    assert m3.registry is custom


def test_metrics_recording_ipv6_gauge_lifecycle_and_histogram() -> None:
    m = MetricsRegistry()

    # Cold start pre-initialized active flagged IP gauges
    cold_body, content_type = m.render_metrics()
    assert isinstance(cold_body, bytes)
    assert "text/plain" in content_type

    cold_samples: dict[str, list[tuple[dict[str, str], float]]] = {}
    for fam in text_string_to_metric_families(cold_body.decode("utf-8")):
        for s in fam.samples:
            cold_samples.setdefault(s.name, []).append((dict(s.labels), float(s.value)))

    flagged_cold = {
        lbls["status"]: val for lbls, val in cold_samples["sentinelshield_flagged_ips_active"]
    }
    assert flagged_cold == {"temporary_flagged": 0.0, "permanent_flagged": 0.0}

    # Record normal + blocked + alerts + rate limit + IPv6 violation + flagged IP transitions
    m.record_request(
        decision=Decision.allow,
        classification=Classification.normal,
        category=DetectionCategory.NONE,
        surface=InspectionSurface.none,
        duration_seconds=0.002,
    )
    m.record_request(
        decision=Decision.block,
        classification=Classification.malicious,
        category=DetectionCategory.SQL_INJECTION,
        surface=InspectionSurface.query,
        duration_seconds=0.015,
    )
    m.record_alert(severity="high", category=DetectionCategory.SQL_INJECTION)
    m.record_rate_limit_block(reason="RATE_LIMIT")
    m.record_ip_violation(source_ip="2001:db8::1", category=DetectionCategory.SQL_INJECTION)
    m.set_flagged_ips_active(temporary_count=1, permanent_count=0)
    m.sync_flagged_ips(
        [
            FlaggedIPState(
                source_ip="2001:db8::1",
                status=IPFlagStatus.permanent_flagged,
                violation_count=3,
                total_requests=10,
                reasons=["SQL_INJECTION"],
                first_seen="2026-12-03T12:00:00Z",
                last_seen="2026-12-03T12:01:00Z",
            )
        ]
    )

    payload_bytes, _ = m.render_metrics()
    samples: dict[str, list[tuple[dict[str, str], float]]] = {}
    for fam in text_string_to_metric_families(payload_bytes.decode("utf-8")):
        for s in fam.samples:
            samples.setdefault(s.name, []).append((dict(s.labels), float(s.value)))

    assert sum(v for _, v in samples["sentinelshield_requests_total"]) == 2.0
    assert sum(v for _, v in samples["sentinelshield_blocked_requests_total"]) == 1.0
    assert sum(v for _, v in samples["sentinelshield_alerts_total"]) == 1.0
    assert sum(v for _, v in samples["sentinelshield_rate_limit_blocks_total"]) == 1.0
    ipv6_samples = [
        lbls["source_ip"] for lbls, _ in samples["sentinelshield_ip_violations_total"]
    ]
    assert "2001:db8::1" in ipv6_samples

    flagged = {lbls["status"]: val for lbls, val in samples["sentinelshield_flagged_ips_active"]}
    assert flagged == {"temporary_flagged": 0.0, "permanent_flagged": 1.0}

    assert samples["sentinelshield_request_inspection_duration_seconds_count"][0][1] == 2.0
    assert samples["sentinelshield_request_inspection_duration_seconds_sum"][0][1] == pytest.approx(0.017)

    buckets = samples["sentinelshield_request_inspection_duration_seconds_bucket"]
    ordered = sorted(
        buckets,
        key=lambda item: float("inf") if item[0]["le"] == "+Inf" else float(item[0]["le"]),
    )
    vals = [v for _, v in ordered]
    assert vals == sorted(vals)
    assert ordered[-1][0]["le"] == "+Inf"
    assert ordered[-1][1] == 2.0

    # Dict-based sync and empty reset + negative duration clamp
    m.sync_flagged_ips([{"status": "temporary_flagged"}, {"status": "clean"}])
    m.record_request(
        decision="allow",
        classification="normal",
        category="NONE",
        surface="none",
        duration_seconds=-0.5,
    )
    after_sync_bytes, _ = m.render_metrics()
    after_sync_samples: dict[str, list[tuple[dict[str, str], float]]] = {}
    for fam in text_string_to_metric_families(after_sync_bytes.decode("utf-8")):
        for s in fam.samples:
            after_sync_samples.setdefault(s.name, []).append((dict(s.labels), float(s.value)))
    flagged_after = {
        lbls["status"]: val
        for lbls, val in after_sync_samples["sentinelshield_flagged_ips_active"]
    }
    assert flagged_after == {"temporary_flagged": 1.0, "permanent_flagged": 0.0}
    assert after_sync_samples["sentinelshield_request_inspection_duration_seconds_count"][0][1] == 3.0


# ---------------------------------------------------------------------------
# Section 3: Prometheus, Grafana, Docker Compose & Live PromQL Validation
# ---------------------------------------------------------------------------


def test_prometheus_grafana_and_compose_provisioning_validity() -> None:
    prom_path = REPO_ROOT / "prometheus" / "prometheus.yml"
    ds_path = REPO_ROOT / "grafana" / "provisioning" / "datasources" / "prometheus.yml"
    dash_prov_path = REPO_ROOT / "grafana" / "provisioning" / "dashboards" / "dashboards.yml"
    compose_path = REPO_ROOT / "docker-compose.yml"
    dash_json_path = REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json"

    for path in (prom_path, ds_path, dash_prov_path, compose_path, dash_json_path):
        assert path.exists(), f"Missing artifact: {path}"

    prom_cfg = yaml.safe_load(prom_path.read_text(encoding="utf-8"))
    scrape_configs = prom_cfg["scrape_configs"]
    assert len(scrape_configs) >= 1
    job = scrape_configs[0]
    assert job["metrics_path"] == "/metrics"
    targets = job["static_configs"][0]["targets"]
    assert any(":8000" in t for t in targets)

    ds_cfg = yaml.safe_load(ds_path.read_text(encoding="utf-8"))
    ds = ds_cfg["datasources"][0]
    assert ds["uid"] == "sentinelshield-prom"
    assert ds["type"] == "prometheus"
    assert ds["url"] == "http://prometheus:9090"
    assert ds["isDefault"] is True

    dash_prov = yaml.safe_load(dash_prov_path.read_text(encoding="utf-8"))
    prov_folder_path = dash_prov["providers"][0]["options"]["path"].rstrip("/")
    assert prov_folder_path == "/var/lib/grafana/dashboards"

    compose_cfg = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = compose_cfg["services"]
    assert {"sentinelshield", "prometheus", "grafana"}.issubset(set(services.keys()))
    grafana_volumes = [str(v) for v in services["grafana"]["volumes"]]
    assert any("/etc/grafana/provisioning" in v for v in grafana_volumes)
    assert any(prov_folder_path in v for v in grafana_volumes)

    for cfg_path in (prom_path, ds_path, compose_path):
        raw_lower = cfg_path.read_text(encoding="utf-8").lower()
        assert "https://" not in raw_lower
        assert "api_key" not in raw_lower
        assert "bearer " not in raw_lower


def test_grafana_dashboard_structure_and_live_promql_validation() -> None:
    dash_json_path = REPO_ROOT / "grafana" / "dashboards" / "sentinelshield_waf.json"
    raw_dash = dash_json_path.read_text(encoding="utf-8")
    assert "${DS_" not in raw_dash

    dash = json.loads(raw_dash)
    assert dash["schemaVersion"] == 39

    panels = _iter_panels(dash)
    assert len(panels) >= 13

    # Unique integer panel IDs, valid 24-col gridPos, datasource UID binding, balanced PromQL
    seen_ids: set[int] = set()
    all_exprs: list[str] = []
    pairs = {"(": ")", "{": "}", "[": "]"}
    closing = {v: k for k, v in pairs.items()}

    for panel in panels:
        pid = panel["id"]
        assert isinstance(pid, int) and pid not in seen_ids
        seen_ids.add(pid)
        gp = panel["gridPos"]
        assert 0 <= gp["x"] and gp["w"] > 0 and gp["h"] > 0 and gp["x"] + gp["w"] <= 24
        assert panel["datasource"]["uid"] == "sentinelshield-prom"

        for target in panel.get("targets", []):
            assert target["datasource"]["uid"] == "sentinelshield-prom"
            expr = target["expr"]
            all_exprs.append(expr)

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
                    assert stack and stack[-1] == closing[ch]
                    stack.pop()
            assert not stack and in_quote is None
            if "rate(" in expr or "increase(" in expr:
                assert re.search(r"\[[^\]]+\]", expr)

    # Populate a MetricsRegistry with representative WAF & IDS events
    registry = MetricsRegistry()
    registry.record_request(
        decision=Decision.allow,
        classification=Classification.normal,
        category=DetectionCategory.NONE,
        surface=InspectionSurface.none,
        duration_seconds=0.001,
    )
    for cat, surf in (
        (DetectionCategory.SQL_INJECTION, InspectionSurface.query),
        (DetectionCategory.XSS, InspectionSurface.body),
        (DetectionCategory.LFI, InspectionSurface.query),
        (DetectionCategory.DIRECTORY_TRAVERSAL, InspectionSurface.url),
        (DetectionCategory.COMMAND_INJECTION, InspectionSurface.headers),
    ):
        registry.record_request(
            decision=Decision.block,
            classification=Classification.malicious,
            category=cat,
            surface=surf,
            duration_seconds=0.004,
        )
        registry.record_alert(severity="high", category=cat)
        registry.record_ip_violation(source_ip="203.0.113.5", category=cat)

    registry.record_request(
        decision=Decision.block,
        classification=Classification.malicious,
        category=DetectionCategory.RATE_LIMIT,
        surface=InspectionSurface.rate_limiter,
        duration_seconds=0.001,
    )
    registry.record_rate_limit_block(reason="RATE_LIMIT")
    registry.record_alert(severity="medium", category=DetectionCategory.RATE_LIMIT)
    registry.set_flagged_ips_active(temporary_count=1, permanent_count=0)

    metrics_bytes, _ = registry.render_metrics()
    live_metrics: set[str] = set()
    live_labels: set[str] = set()
    for fam in text_string_to_metric_families(metrics_bytes.decode("utf-8")):
        for s in fam.samples:
            live_metrics.add(s.name)
            live_labels.update(s.labels.keys())

    for expr in all_exprs:
        q_metrics, q_labels = _extract_promql_metrics_and_labels(expr)
        assert q_metrics, f"Missing sentinelshield_* metric in {expr!r}"
        assert q_metrics.issubset(live_metrics), (
            f"Metrics {q_metrics - live_metrics} missing from live exposition in {expr!r}"
        )
        assert q_labels.issubset(live_labels), (
            f"Labels {q_labels - live_labels} missing from live exposition in {expr!r}"
        )
