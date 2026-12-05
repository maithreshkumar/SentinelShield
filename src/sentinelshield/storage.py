from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any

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


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_utc_iso(ts: str) -> datetime:
    cleaned = ts.strip()
    if cleaned[-1:] in ("Z", "z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_now(now: datetime | None) -> datetime:
    if now is None:
        return _utc_now()
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _decode_json_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(item) for item in raw]
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return []
        try:
            decoded = json.loads(stripped)
            if isinstance(decoded, list):
                return [str(item) for item in decoded]
        except json.JSONDecodeError:
            pass
    return []


class SecurityRepository:
    """Thread-safe SQLite + append-only JSONL persistence for SentinelShield."""

    def __init__(self, db_path: Path, log_path: Path) -> None:
        self.db_path = Path(db_path)
        self.log_path = Path(log_path)
        self._lock = threading.RLock()
        self._closed = False

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.touch(exist_ok=True)

        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS security_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    query_string TEXT NOT NULL DEFAULT '',
                    classification TEXT NOT NULL,
                    detection_category TEXT NOT NULL,
                    matched_categories TEXT NOT NULL DEFAULT '[]',
                    matched_rules TEXT NOT NULL DEFAULT '[]',
                    matched_surface TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    evidence TEXT NOT NULL DEFAULT '',
                    ip_status TEXT NOT NULL,
                    alert_id TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_security_events_ts
                    ON security_events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_security_events_decision_cat
                    ON security_events(decision, detection_category);

                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    message TEXT NOT NULL,
                    event_id TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_ts
                    ON alerts(timestamp);

                CREATE TABLE IF NOT EXISTS flagged_ips (
                    source_ip TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    violation_count INTEGER NOT NULL DEFAULT 0,
                    total_requests INTEGER NOT NULL DEFAULT 0,
                    reasons TEXT NOT NULL DEFAULT '[]',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    expires_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_flagged_ips_status
                    ON flagged_ips(status);
                """
            )

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def __enter__(self) -> SecurityRepository:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def record_event(self, event: SecurityEvent) -> None:
        """Persist a SecurityEvent atomically to SQLite and append one JSONL line."""
        payload = event.model_dump(mode="json")
        line = (
            json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
            .replace("\u0085", "\\u0085")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
            + "\n"
        )
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO security_events (
                        event_id,
                        timestamp,
                        source_ip,
                        method,
                        path,
                        query_string,
                        classification,
                        detection_category,
                        matched_categories,
                        matched_rules,
                        matched_surface,
                        decision,
                        status_code,
                        evidence,
                        ip_status,
                        alert_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        payload["event_id"],
                        payload["timestamp"],
                        payload["source_ip"],
                        payload["method"],
                        payload["path"],
                        payload["query_string"],
                        payload["classification"],
                        payload["detection_category"],
                        json.dumps(payload["matched_categories"], ensure_ascii=False),
                        json.dumps(payload["matched_rules"], ensure_ascii=False),
                        payload["matched_surface"],
                        payload["decision"],
                        int(payload["status_code"]),
                        payload["evidence"],
                        payload["ip_status"],
                        payload["alert_id"],
                    ),
                )
            with self.log_path.open("a", encoding="utf-8", newline="\n") as fp:
                fp.write(line)
                fp.flush()
                os.fsync(fp.fileno())

    def record_alert(self, alert: AlertEvent) -> None:
        """Persist an AlertEvent to the SQLite alerts table."""
        payload = alert.model_dump(mode="json")
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO alerts (
                        alert_id,
                        timestamp,
                        source_ip,
                        severity,
                        category,
                        decision,
                        message,
                        event_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        payload["alert_id"],
                        payload["timestamp"],
                        payload["source_ip"],
                        payload["severity"],
                        payload["category"],
                        payload["decision"],
                        payload["message"],
                        payload["event_id"],
                    ),
                )

    def upsert_flagged_ip(self, state: FlaggedIPState) -> None:
        """Insert or update a FlaggedIPState record in SQLite."""
        payload = state.model_dump(mode="json")
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO flagged_ips (
                        source_ip,
                        status,
                        violation_count,
                        total_requests,
                        reasons,
                        first_seen,
                        last_seen,
                        expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(source_ip) DO UPDATE SET
                        status = excluded.status,
                        violation_count = excluded.violation_count,
                        total_requests = excluded.total_requests,
                        reasons = excluded.reasons,
                        first_seen = excluded.first_seen,
                        last_seen = excluded.last_seen,
                        expires_at = excluded.expires_at
                    """,
                    (
                        payload["source_ip"],
                        payload["status"],
                        int(payload["violation_count"]),
                        int(payload["total_requests"]),
                        json.dumps(payload["reasons"], ensure_ascii=False),
                        payload["first_seen"],
                        payload["last_seen"],
                        payload["expires_at"],
                    ),
                )

    def list_events(
        self,
        limit: int = 100,
        decision: Decision | str | None = None,
        category: DetectionCategory | str | None = None,
    ) -> list[dict[str, Any]]:
        """List stored security events newest-first with optional filters."""
        if limit <= 0:
            return []

        clauses: list[str] = []
        params: list[Any] = []
        if decision:
            clauses.append("decision = ?")
            params.append(decision.value if isinstance(decision, Enum) else str(decision))
        if category:
            clauses.append("detection_category = ?")
            params.append(category.value if isinstance(category, Enum) else str(category))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            "SELECT rowid, event_id, timestamp, source_ip, method, path, query_string, "
            "classification, detection_category, matched_categories, matched_rules, "
            "matched_surface, decision, status_code, evidence, ip_status, alert_id "
            f"FROM security_events {where_sql}"
        )

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()

        sorted_rows = sorted(
            rows,
            key=lambda row: (_parse_utc_iso(row["timestamp"]), row["rowid"]),
            reverse=True,
        )[: int(limit)]

        results: list[dict[str, Any]] = []
        for row in sorted_rows:
            item = dict(row)
            item.pop("rowid", None)
            item["matched_categories"] = _decode_json_list(item.get("matched_categories"))
            item["matched_rules"] = _decode_json_list(item.get("matched_rules"))
            results.append(item)
        return results

    def list_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        """List stored alerts newest-first."""
        if limit <= 0:
            return []

        sql = (
            "SELECT rowid, alert_id, timestamp, source_ip, severity, category, "
            "decision, message, event_id "
            "FROM alerts"
        )
        with self._lock:
            rows = self._conn.execute(sql).fetchall()

        sorted_rows = sorted(
            rows,
            key=lambda row: (_parse_utc_iso(row["timestamp"]), row["rowid"]),
            reverse=True,
        )[: int(limit)]

        results: list[dict[str, Any]] = []
        for row in sorted_rows:
            item = dict(row)
            item.pop("rowid", None)
            results.append(item)
        return results

    def list_flagged_ips(
        self,
        include_clean: bool = False,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """List flagged IP records, excluding clean and expired temporary entries by default."""
        now_dt = _normalize_now(now)
        sql = (
            "SELECT source_ip, status, violation_count, total_requests, "
            "reasons, first_seen, last_seen, expires_at "
            "FROM flagged_ips"
        )
        with self._lock:
            rows = self._conn.execute(sql).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            status = item.get("status", "")
            if not include_clean:
                if status == IPFlagStatus.clean.value:
                    continue
                if status == IPFlagStatus.temporary_flagged.value:
                    expires_raw = item.get("expires_at")
                    if expires_raw is not None and _parse_utc_iso(expires_raw) <= now_dt:
                        continue
            item["reasons"] = _decode_json_list(item.get("reasons"))
            results.append(item)

        results.sort(
            key=lambda entry: (
                -_parse_utc_iso(entry["last_seen"]).timestamp(),
                entry["source_ip"],
            )
        )
        return results

    def get_stats(
        self,
        window_minutes: int = 60,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Compute windowed traffic, detection, alert, and flagged-IP statistics."""
        now_dt = _normalize_now(now)
        cutoff = now_dt - timedelta(minutes=window_minutes) if window_minutes > 0 else None

        with self._lock:
            event_rows = self._conn.execute(
                "SELECT timestamp, classification, detection_category, matched_surface, decision "
                "FROM security_events"
            ).fetchall()
            alert_rows = self._conn.execute("SELECT timestamp FROM alerts").fetchall()
            flagged_ips_count = len(self.list_flagged_ips(include_clean=False, now=now_dt))

        total_requests = 0
        allowed_requests = 0
        blocked_requests = 0
        malicious_requests = 0
        suspicious_requests = 0
        category_counts: Counter[str] = Counter()
        surface_counts: Counter[str] = Counter()
        trend_buckets: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"total": 0, "allowed": 0, "blocked": 0, "malicious": 0}
        )

        for row in event_rows:
            dt = _parse_utc_iso(row["timestamp"])
            if cutoff is not None and dt < cutoff:
                continue

            total_requests += 1
            decision = row["decision"]
            classification = row["classification"]
            category = row["detection_category"]
            surface = row["matched_surface"]

            if decision == Decision.allow.value:
                allowed_requests += 1
            elif decision == Decision.block.value:
                blocked_requests += 1

            if classification == Classification.malicious.value:
                malicious_requests += 1
            elif classification == Classification.suspicious.value:
                suspicious_requests += 1

            if category and category != DetectionCategory.NONE.value:
                category_counts[category] += 1

            if surface and surface != InspectionSurface.none.value:
                surface_counts[surface] += 1

            bucket_key = (
                dt.replace(second=0, microsecond=0)
                .isoformat()
                .replace("+00:00", "Z")
            )
            bucket = trend_buckets[bucket_key]
            bucket["total"] += 1
            if decision == Decision.allow.value:
                bucket["allowed"] += 1
            elif decision == Decision.block.value:
                bucket["blocked"] += 1
            if classification == Classification.malicious.value:
                bucket["malicious"] += 1

        active_alerts_count = 0
        for row in alert_rows:
            dt = _parse_utc_iso(row["timestamp"])
            if cutoff is None or dt >= cutoff:
                active_alerts_count += 1

        traffic_trend = [
            {
                "bucket": bucket_key,
                "total": counts["total"],
                "allowed": counts["allowed"],
                "blocked": counts["blocked"],
                "malicious": counts["malicious"],
            }
            for bucket_key, counts in sorted(trend_buckets.items(), key=lambda item: item[0])
        ]

        return {
            "total_requests": total_requests,
            "allowed_requests": allowed_requests,
            "blocked_requests": blocked_requests,
            "malicious_requests": malicious_requests,
            "suspicious_requests": suspicious_requests,
            "flagged_ips_count": flagged_ips_count,
            "active_alerts_count": active_alerts_count,
            "category_counts": dict(category_counts),
            "surface_counts": dict(surface_counts),
            "traffic_trend": traffic_trend,
        }
