from __future__ import annotations

from enum import Enum
from typing import Any, Mapping, Sequence

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

from sentinelshield.models import (
    Classification,
    Decision,
    DetectionCategory,
    FlaggedIPState,
    InspectionSurface,
    IPFlagStatus,
)


def _val(value: Enum | str) -> str:
    return value.value if isinstance(value, Enum) else str(value)


class MetricsRegistry:
    """Isolated Prometheus metrics registry for SentinelShield telemetry."""

    DEFAULT_DURATION_BUCKETS = (
        0.0005,
        0.001,
        0.0025,
        0.005,
        0.01,
        0.025,
        0.05,
        0.1,
        0.25,
        0.5,
        1.0,
        2.5,
    )

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = (
            registry if registry is not None else CollectorRegistry(auto_describe=True)
        )

        self.requests_total = Counter(
            "sentinelshield_requests_total",
            "Total inspected HTTP requests",
            ("decision", "classification", "category", "surface"),
            registry=self.registry,
        )
        self.blocked_requests_total = Counter(
            "sentinelshield_blocked_requests_total",
            "Total blocked HTTP requests",
            ("category", "surface"),
            registry=self.registry,
        )
        self.alerts_total = Counter(
            "sentinelshield_alerts_total",
            "Total generated security alerts",
            ("severity", "category"),
            registry=self.registry,
        )
        self.rate_limit_blocks_total = Counter(
            "sentinelshield_rate_limit_blocks_total",
            "Total rate-limit and abuse blocks",
            ("reason",),
            registry=self.registry,
        )
        self.ip_violations_total = Counter(
            "sentinelshield_ip_violations_total",
            "Total security and rate-limit violations per IP",
            ("source_ip", "category"),
            registry=self.registry,
        )
        self.flagged_ips_active = Gauge(
            "sentinelshield_flagged_ips_active",
            "Currently active flagged IP addresses by status",
            ("status",),
            registry=self.registry,
        )
        self.request_inspection_duration_seconds = Histogram(
            "sentinelshield_request_inspection_duration_seconds",
            "Time spent inspecting incoming HTTP requests in seconds",
            buckets=self.DEFAULT_DURATION_BUCKETS,
            registry=self.registry,
        )

        # Pre-initialize status labels so /metrics always exposes valid series on cold start.
        self.flagged_ips_active.labels(status=IPFlagStatus.temporary_flagged.value).set(0.0)
        self.flagged_ips_active.labels(status=IPFlagStatus.permanent_flagged.value).set(0.0)

    def record_request(
        self,
        decision: Decision | str,
        classification: Classification | str,
        category: DetectionCategory | str,
        surface: InspectionSurface | str,
        duration_seconds: float = 0.0,
    ) -> None:
        """Record an inspected request, optional block count, and inspection latency."""
        decision_val = _val(decision)
        classification_val = _val(classification)
        category_val = _val(category)
        surface_val = _val(surface)

        self.requests_total.labels(
            decision=decision_val,
            classification=classification_val,
            category=category_val,
            surface=surface_val,
        ).inc()

        if decision_val == Decision.block.value:
            self.blocked_requests_total.labels(
                category=category_val,
                surface=surface_val,
            ).inc()

        self.request_inspection_duration_seconds.observe(max(0.0, float(duration_seconds)))

    def record_alert(
        self,
        severity: str,
        category: DetectionCategory | str,
    ) -> None:
        """Increment alert counter for the given severity and category."""
        self.alerts_total.labels(
            severity=str(severity),
            category=_val(category),
        ).inc()

    def record_rate_limit_block(self, reason: str) -> None:
        """Increment rate-limit/abuse block counter for the given reason."""
        self.rate_limit_blocks_total.labels(reason=str(reason)).inc()

    def record_ip_violation(
        self,
        source_ip: str,
        category: DetectionCategory | str,
    ) -> None:
        """Increment per-IP violation counter."""
        self.ip_violations_total.labels(
            source_ip=str(source_ip),
            category=_val(category),
        ).inc()

    def set_flagged_ips_active(
        self,
        temporary_count: int,
        permanent_count: int,
    ) -> None:
        """Set active flagged IP gauges for temporary and permanent statuses."""
        self.flagged_ips_active.labels(
            status=IPFlagStatus.temporary_flagged.value
        ).set(float(max(0, temporary_count)))
        self.flagged_ips_active.labels(
            status=IPFlagStatus.permanent_flagged.value
        ).set(float(max(0, permanent_count)))

    def sync_flagged_ips(
        self,
        flagged_states: Sequence[FlaggedIPState | Mapping[str, Any]],
    ) -> None:
        """Synchronize active flagged IP gauges from FlaggedIPState items or dicts."""
        temporary_count = 0
        permanent_count = 0
        for item in flagged_states:
            if isinstance(item, Mapping):
                status = _val(item.get("status", ""))
            else:
                status = _val(item.status)
            if status == IPFlagStatus.temporary_flagged.value:
                temporary_count += 1
            elif status == IPFlagStatus.permanent_flagged.value:
                permanent_count += 1
        self.set_flagged_ips_active(
            temporary_count=temporary_count,
            permanent_count=permanent_count,
        )

    def render_metrics(self) -> tuple[bytes, str]:
        """Return Prometheus exposition payload bytes and content-type header."""
        return generate_latest(self.registry), CONTENT_TYPE_LATEST
