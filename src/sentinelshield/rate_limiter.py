from __future__ import annotations

import hashlib
import ipaddress
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Mapping

from sentinelshield.config import Settings
from sentinelshield.models import (
    DetectionCategory,
    FlaggedIPState,
    IPFlagStatus,
    RateLimitDecision,
)


def _get_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            return str(value)
    return None


def _parse_valid_ip(candidate: str | None) -> str | None:
    if candidate is None:
        return None
    cleaned = candidate.strip()
    if not cleaned:
        return None
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    return str(ip_obj)


def resolve_client_ip(
    remote_addr: str | None,
    headers: Mapping[str, str],
    trust_proxy_headers: bool = True,
) -> str:
    """Resolve client IP from remote_addr and optional trusted proxy headers."""
    if trust_proxy_headers and headers:
        test_ip = _parse_valid_ip(_get_header_ci(headers, "X-Test-Client-IP"))
        if test_ip is not None:
            return test_ip

        xff = _get_header_ci(headers, "X-Forwarded-For")
        if xff:
            for part in xff.split(","):
                parsed = _parse_valid_ip(part)
                if parsed is not None:
                    return parsed

    if remote_addr is None or not remote_addr.strip():
        return "0.0.0.0"

    parsed_remote = _parse_valid_ip(remote_addr)
    if parsed_remote is not None:
        return parsed_remote
    return remote_addr.strip()


def _resolve_now(now: float | None) -> float:
    return time.time() if now is None else float(now)


def _to_utc_datetime(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def _to_iso_z(ts: float) -> str:
    return _to_utc_datetime(ts).isoformat().replace("+00:00", "Z")


@dataclass
class _IPRecord:
    source_ip: str
    first_seen: float
    last_seen: float
    status: IPFlagStatus = IPFlagStatus.clean
    violation_count: int = 0
    total_requests: int = 0
    reasons: list[str] = field(default_factory=list)
    expires_at: float | None = None
    request_timestamps: deque[float] = field(default_factory=deque)
    signature_history: deque[tuple[float, tuple[str, str, str]]] = field(default_factory=deque)
    path_history: deque[tuple[float, str]] = field(default_factory=deque)


class RateLimiter:
    """Thread-safe sliding-window rate limiter, abuse detector, and IP flagging state machine."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._lock = threading.Lock()
        self._records: dict[str, _IPRecord] = {}

    def _get_or_create_record(self, ip: str, now: float) -> _IPRecord:
        record = self._records.get(ip)
        if record is None:
            record = _IPRecord(source_ip=ip, first_seen=now, last_seen=now)
            self._records[ip] = record
        return record

    def _prune_window(self, record: _IPRecord, now: float) -> None:
        cutoff = now - self.settings.rate_limit_window_seconds
        while record.request_timestamps and record.request_timestamps[0] <= cutoff:
            record.request_timestamps.popleft()
        while record.signature_history and record.signature_history[0][0] <= cutoff:
            record.signature_history.popleft()
        while record.path_history and record.path_history[0][0] <= cutoff:
            record.path_history.popleft()

    def _expire_if_needed(self, record: _IPRecord, now: float) -> None:
        if (
            record.status == IPFlagStatus.temporary_flagged
            and record.expires_at is not None
            and now >= record.expires_at
        ):
            record.status = IPFlagStatus.clean
            record.expires_at = None
            record.request_timestamps.clear()
            record.signature_history.clear()
            record.path_history.clear()

    def _apply_violation(
        self,
        record: _IPRecord,
        category: DetectionCategory,
        now: float,
        *,
        immediate_temp_flag: bool,
    ) -> IPFlagStatus:
        record.violation_count += 1
        record.reasons.append(category.value)
        record.last_seen = now

        repeat_offender_threshold = min(
            2, max(1, self.settings.perm_ban_violation_threshold - 1)
        )

        if (
            record.status == IPFlagStatus.permanent_flagged
            or record.violation_count >= self.settings.perm_ban_violation_threshold
        ):
            record.status = IPFlagStatus.permanent_flagged
            record.expires_at = None
            record.request_timestamps.clear()
            record.signature_history.clear()
            record.path_history.clear()
        elif (
            immediate_temp_flag
            or record.status == IPFlagStatus.temporary_flagged
            or record.violation_count >= repeat_offender_threshold
        ):
            record.status = IPFlagStatus.temporary_flagged
            record.expires_at = now + self.settings.temp_ban_seconds
        else:
            record.status = IPFlagStatus.clean
            record.expires_at = None

        return record.status

    def check_request(
        self,
        source_ip: str,
        method: str,
        path: str,
        body_bytes: bytes = b"",
        now: float | None = None,
    ) -> RateLimitDecision:
        ts = _resolve_now(now)
        ip = source_ip.strip() or "0.0.0.0"
        norm_method = method.strip().upper() or "GET"
        norm_path = path or "/"
        body_hash = hashlib.sha256(body_bytes or b"").hexdigest()

        with self._lock:
            record = self._get_or_create_record(ip, ts)
            record.total_requests += 1
            record.last_seen = ts
            self._expire_if_needed(record, ts)

            # Step 1: Existing flag gate
            if record.status in (
                IPFlagStatus.temporary_flagged,
                IPFlagStatus.permanent_flagged,
            ):
                self._prune_window(record, ts)
                return RateLimitDecision(
                    allowed=False,
                    detection_category=DetectionCategory.RATE_LIMIT,
                    ip_status=record.status,
                    reason=f"IP is {record.status.value} (violations={record.violation_count})",
                    request_count_in_window=len(record.request_timestamps),
                    violation_count=record.violation_count,
                    expires_at=(
                        _to_utc_datetime(record.expires_at)
                        if record.expires_at is not None
                        else None
                    ),
                )

            # Step 2: Sliding window update
            self._prune_window(record, ts)
            signature = (norm_method, norm_path, body_hash)
            record.request_timestamps.append(ts)
            record.signature_history.append((ts, signature))
            record.path_history.append((ts, norm_path))

            request_count = len(record.request_timestamps)
            identical_sig_count = sum(
                1 for _, sig in record.signature_history if sig == signature
            )
            distinct_path_count = len({p for _, p in record.path_history})

            # Step 3: Deterministic threshold checks
            breach_cat: DetectionCategory | None = None
            reason = ""
            if request_count > self.settings.rate_limit_max_requests:
                breach_cat = DetectionCategory.RATE_LIMIT
                reason = (
                    f"Rate limit exceeded: {request_count} requests in "
                    f"{self.settings.rate_limit_window_seconds}s "
                    f"(max {self.settings.rate_limit_max_requests})"
                )
            elif identical_sig_count >= self.settings.brute_force_threshold:
                breach_cat = DetectionCategory.BRUTE_FORCE
                reason = (
                    f"Brute-force pattern detected: {identical_sig_count} identical requests in "
                    f"{self.settings.rate_limit_window_seconds}s"
                )
            elif distinct_path_count >= self.settings.scan_threshold:
                breach_cat = DetectionCategory.AUTOMATED_SCANNING
                reason = (
                    f"Automated scanning detected: {distinct_path_count} distinct paths in "
                    f"{self.settings.rate_limit_window_seconds}s"
                )
            else:
                return RateLimitDecision(
                    allowed=True,
                    detection_category=DetectionCategory.NONE,
                    ip_status=record.status,
                    reason="Allowed",
                    request_count_in_window=request_count,
                    violation_count=record.violation_count,
                    expires_at=None,
                )

            # Step 4: Apply violation & flag IP
            self._apply_violation(record, breach_cat, ts, immediate_temp_flag=True)
            return RateLimitDecision(
                allowed=False,
                detection_category=breach_cat,
                ip_status=record.status,
                reason=reason,
                request_count_in_window=request_count,
                violation_count=record.violation_count,
                expires_at=(
                    _to_utc_datetime(record.expires_at)
                    if record.expires_at is not None
                    else None
                ),
            )

    def record_security_violation(
        self,
        source_ip: str,
        category: DetectionCategory,
        now: float | None = None,
    ) -> IPFlagStatus:
        ts = _resolve_now(now)
        ip = source_ip.strip() or "0.0.0.0"

        with self._lock:
            record = self._get_or_create_record(ip, ts)
            self._expire_if_needed(record, ts)
            return self._apply_violation(record, category, ts, immediate_temp_flag=False)

    def get_flagged_ips(self, now: float | None = None) -> list[FlaggedIPState]:
        ts = _resolve_now(now)
        with self._lock:
            flagged_records: list[_IPRecord] = []
            for record in self._records.values():
                self._expire_if_needed(record, ts)
                if record.status in (
                    IPFlagStatus.temporary_flagged,
                    IPFlagStatus.permanent_flagged,
                ):
                    flagged_records.append(record)

            flagged_records.sort(key=lambda r: (-r.last_seen, r.source_ip))
            return [
                FlaggedIPState(
                    source_ip=rec.source_ip,
                    status=rec.status,
                    violation_count=rec.violation_count,
                    total_requests=rec.total_requests,
                    reasons=list(rec.reasons),
                    first_seen=_to_iso_z(rec.first_seen),
                    last_seen=_to_iso_z(rec.last_seen),
                    expires_at=_to_iso_z(rec.expires_at) if rec.expires_at is not None else None,
                )
                for rec in flagged_records
            ]
