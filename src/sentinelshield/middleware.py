from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, MutableMapping
from urllib.parse import parse_qsl

from sentinelshield.config import Settings
from sentinelshield.metrics import MetricsRegistry
from sentinelshield.models import (
    AlertEvent,
    Classification,
    Decision,
    InspectionSurface,
    IPFlagStatus,
    SecurityEvent,
)
from sentinelshield.rate_limiter import RateLimiter, resolve_client_ip
from sentinelshield.rules.engine import InspectionEngine
from sentinelshield.storage import SecurityRepository

Scope = MutableMapping[str, Any]
Receive = Callable[[], Any]
Send = Callable[[MutableMapping[str, Any]], Any]
ASGIApp = Callable[[Scope, Receive, Send], Any]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _is_management_route(path: str) -> bool:
    return (
        path == "/"
        or path == "/health"
        or path == "/metrics"
        or path == "/dashboard"
        or path == "/api"
        or path.startswith("/api/")
        or path == "/static"
        or path.startswith("/static/")
    )


def _matches_prefix(path: str, prefix: str) -> bool:
    stripped = prefix.strip()
    if not stripped:
        return False
    if stripped == "/":
        return not _is_management_route(path)
    normalized = stripped.rstrip("/")
    if not normalized:
        return not _is_management_route(path)
    return path == normalized or path.startswith(normalized + "/")


def _extract_raw_path(scope: Scope, fallback_path: str) -> str:
    raw_path_val = scope.get("raw_path")
    if isinstance(raw_path_val, (bytes, bytearray)) and raw_path_val:
        decoded = bytes(raw_path_val).decode("latin-1")
        if "?" in decoded:
            decoded = decoded.split("?", 1)[0]
        if decoded:
            return decoded
    return fallback_path


def _extract_headers(scope: Scope) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_name, raw_val in scope.get("headers") or ():
        name = bytes(raw_name).decode("latin-1").lower()
        val = bytes(raw_val).decode("latin-1")
        if name in headers:
            sep = "; " if name == "cookie" else ", "
            headers[name] = f"{headers[name]}{sep}{val}"
        else:
            headers[name] = val
    return headers


async def _send_json_response(
    send: Send,
    status_code: int,
    payload: dict[str, Any],
) -> None:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": int(status_code),
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


class SentinelShieldMiddleware:
    """Pure ASGI WAF inspection, rate-limiting, alerting, and telemetry middleware."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        settings: Settings,
        engine: InspectionEngine,
        rate_limiter: RateLimiter,
        repository: SecurityRepository,
        metrics: MetricsRegistry,
    ) -> None:
        self.app = app
        self.settings = settings
        self.engine = engine
        self.rate_limiter = rate_limiter
        self.repository = repository
        self.metrics = metrics

    def _is_protected(self, path: str) -> bool:
        prefixes = self.settings.protected_prefixes
        if not prefixes:
            return False
        return any(_matches_prefix(path, prefix) for prefix in prefixes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        canonical_path = str(scope.get("path") or "/")
        if not self._is_protected(canonical_path):
            await self.app(scope, receive, send)
            return

        t0 = time.perf_counter()

        method = str(scope.get("method") or "GET").upper()
        raw_path = _extract_raw_path(scope, canonical_path)
        query_bytes = scope.get("query_string") or b""
        query_string = (
            bytes(query_bytes).decode("latin-1")
            if isinstance(query_bytes, (bytes, bytearray))
            else str(query_bytes)
        )
        query_params = parse_qsl(query_string, keep_blank_values=True)
        headers = _extract_headers(scope)

        client = scope.get("client")
        client_host = (
            str(client[0])
            if isinstance(client, (tuple, list)) and len(client) >= 1 and client[0]
            else None
        )
        source_ip = resolve_client_ip(
            client_host,
            headers,
            trust_proxy_headers=self.settings.trust_proxy_headers,
        )

        # Read and cache request body once so downstream handlers receive full replay.
        body_chunks: list[bytes] = []
        while True:
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "http.request":
                chunk = message.get("body") or b""
                if chunk:
                    body_chunks.append(bytes(chunk))
                if not message.get("more_body", False):
                    break
            elif msg_type == "http.disconnect":
                break
        body_bytes = b"".join(body_chunks)

        body_sent = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.disconnect"}

        # Step 1: Rate-limit / brute-force / scan / active-ban gate
        rl_body = body_bytes if body_bytes else query_string.encode("utf-8")
        rl_decision = self.rate_limiter.check_request(
            source_ip=source_ip,
            method=method,
            path=canonical_path,
            body_bytes=rl_body,
        )

        if not rl_decision.allowed:
            event_id = str(uuid.uuid4())
            now_iso = _utc_now_iso()
            severity = (
                "critical"
                if rl_decision.ip_status == IPFlagStatus.permanent_flagged
                else "high"
            )
            alert = AlertEvent(
                alert_id=str(uuid.uuid4()),
                timestamp=now_iso,
                source_ip=source_ip,
                severity=severity,
                category=rl_decision.detection_category,
                decision=Decision.block,
                message=rl_decision.reason,
                event_id=event_id,
            )
            event = SecurityEvent(
                event_id=event_id,
                timestamp=now_iso,
                source_ip=source_ip,
                method=method,
                path=canonical_path,
                query_string=query_string,
                classification=Classification.malicious,
                detection_category=rl_decision.detection_category,
                matched_categories=[rl_decision.detection_category],
                matched_rules=[],
                matched_surface=InspectionSurface.rate_limiter,
                decision=Decision.block,
                status_code=429,
                evidence=rl_decision.reason,
                ip_status=rl_decision.ip_status,
                alert_id=alert.alert_id,
            )

            flagged_states = self.rate_limiter.get_flagged_ips()
            self.repository.record_alert(alert)
            self.repository.record_event(event)
            for state in flagged_states:
                self.repository.upsert_flagged_ip(state)

            duration = time.perf_counter() - t0
            self.metrics.record_request(
                decision=Decision.block,
                classification=Classification.malicious,
                category=rl_decision.detection_category,
                surface=InspectionSurface.rate_limiter,
                duration_seconds=duration,
            )
            self.metrics.record_alert(alert.severity, alert.category)
            self.metrics.record_rate_limit_block(rl_decision.detection_category.value)
            self.metrics.record_ip_violation(source_ip, rl_decision.detection_category)
            self.metrics.sync_flagged_ips(flagged_states)

            await _send_json_response(
                send,
                429,
                {
                    "decision": Decision.block.value,
                    "classification": Classification.malicious.value,
                    "detection_category": rl_decision.detection_category.value,
                    "matched_rules": [],
                    "matched_surface": InspectionSurface.rate_limiter.value,
                    "ip_status": rl_decision.ip_status.value,
                    "event_id": event_id,
                    "source_ip": source_ip,
                    "message": rl_decision.reason,
                },
            )
            return

        # Step 2: Signature inspection across URL, query, headers, and body
        result = self.engine.inspect_request(
            method=method,
            path=raw_path,
            query_params=query_params,
            headers=headers,
            body=body_bytes,
        )
        matched_rule_ids = list(dict.fromkeys(m.rule_id for m in result.matched_rules))
        inspection_duration = time.perf_counter() - t0

        if result.decision == Decision.block:
            ip_status = self.rate_limiter.record_security_violation(
                source_ip,
                result.detection_category,
            )
            event_id = str(uuid.uuid4())
            now_iso = _utc_now_iso()
            if ip_status == IPFlagStatus.permanent_flagged:
                severity = "critical"
            elif result.classification == Classification.malicious:
                severity = "high"
            else:
                severity = "medium"

            message = (
                f"Blocked {result.classification.value} request "
                f"({result.detection_category.value}) on {result.matched_surface.value}"
            )
            alert = AlertEvent(
                alert_id=str(uuid.uuid4()),
                timestamp=now_iso,
                source_ip=source_ip,
                severity=severity,
                category=result.detection_category,
                decision=Decision.block,
                message=message,
                event_id=event_id,
            )
            event = SecurityEvent(
                event_id=event_id,
                timestamp=now_iso,
                source_ip=source_ip,
                method=method,
                path=canonical_path,
                query_string=query_string,
                classification=result.classification,
                detection_category=result.detection_category,
                matched_categories=result.matched_categories,
                matched_rules=matched_rule_ids,
                matched_surface=result.matched_surface,
                decision=Decision.block,
                status_code=403,
                evidence=result.evidence,
                ip_status=ip_status,
                alert_id=alert.alert_id,
            )

            flagged_states = self.rate_limiter.get_flagged_ips()
            self.repository.record_alert(alert)
            self.repository.record_event(event)
            for state in flagged_states:
                self.repository.upsert_flagged_ip(state)

            self.metrics.record_request(
                decision=Decision.block,
                classification=result.classification,
                category=result.detection_category,
                surface=result.matched_surface,
                duration_seconds=inspection_duration,
            )
            self.metrics.record_alert(alert.severity, alert.category)
            self.metrics.record_ip_violation(source_ip, result.detection_category)
            self.metrics.sync_flagged_ips(flagged_states)

            await _send_json_response(
                send,
                403,
                {
                    "decision": Decision.block.value,
                    "classification": result.classification.value,
                    "detection_category": result.detection_category.value,
                    "matched_rules": matched_rule_ids,
                    "matched_surface": result.matched_surface.value,
                    "ip_status": ip_status.value,
                    "event_id": event_id,
                    "source_ip": source_ip,
                    "message": message,
                },
            )
            return

        # Step 3: Allowed request -> forward downstream and record telemetry
        captured_status_code = 200
        response_started = False

        async def send_wrapper(message: MutableMapping[str, Any]) -> None:
            nonlocal captured_status_code, response_started
            if message.get("type") == "http.response.start":
                response_started = True
                captured_status_code = int(message.get("status", 200))
            await send(message)

        try:
            await self.app(scope, replay_receive, send_wrapper)
        except Exception:
            if not response_started:
                captured_status_code = 500
            raise
        finally:
            event_id = str(uuid.uuid4())
            now_iso = _utc_now_iso()
            alert_id: str | None = None

            if result.classification == Classification.suspicious:
                alert = AlertEvent(
                    alert_id=str(uuid.uuid4()),
                    timestamp=now_iso,
                    source_ip=source_ip,
                    severity="low",
                    category=result.detection_category,
                    decision=Decision.allow,
                    message=(
                        f"Allowed suspicious request ({result.detection_category.value}) "
                        f"on {result.matched_surface.value}"
                    ),
                    event_id=event_id,
                )
                alert_id = alert.alert_id
                self.repository.record_alert(alert)
                self.metrics.record_alert(alert.severity, alert.category)

            event = SecurityEvent(
                event_id=event_id,
                timestamp=now_iso,
                source_ip=source_ip,
                method=method,
                path=canonical_path,
                query_string=query_string,
                classification=result.classification,
                detection_category=result.detection_category,
                matched_categories=result.matched_categories,
                matched_rules=matched_rule_ids,
                matched_surface=result.matched_surface,
                decision=Decision.allow,
                status_code=captured_status_code,
                evidence=result.evidence,
                ip_status=rl_decision.ip_status,
                alert_id=alert_id,
            )
            self.repository.record_event(event)

            flagged_states = self.rate_limiter.get_flagged_ips()
            self.metrics.record_request(
                decision=Decision.allow,
                classification=result.classification,
                category=result.detection_category,
                surface=result.matched_surface,
                duration_seconds=inspection_duration,
            )
            self.metrics.sync_flagged_ips(flagged_states)
