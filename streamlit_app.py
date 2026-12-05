"""Streamlit Community Cloud entrypoint for SentinelShield WAF/IDS."""

from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import pandas as pd
import streamlit as st

from sentinelshield.config import get_settings
from sentinelshield.metrics import MetricsRegistry
from sentinelshield.models import (
    AlertEvent,
    Classification,
    Decision,
    DetectionCategory,
    IPFlagStatus,
    InspectionSurface,
    SecurityEvent,
)
from sentinelshield.rate_limiter import RateLimiter
from sentinelshield.rules.engine import InspectionEngine
from sentinelshield.storage import SecurityRepository


@st.cache_resource
def get_services():
    settings = get_settings()
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    settings.log_path.parent.mkdir(parents=True, exist_ok=True)
    engine = InspectionEngine(
        rules_path=settings.rules_path,
        suspicious_action=settings.suspicious_action,
    )
    limiter = RateLimiter(settings)
    repo = SecurityRepository(db_path=settings.db_path, log_path=settings.log_path)
    metrics = MetricsRegistry()
    return settings, engine, limiter, repo, metrics


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def process_simulated_request(
    method: str,
    path: str,
    query_params: dict[str, str],
    headers: dict[str, str],
    body: str,
    source_ip: str,
) -> dict:
    _, engine, limiter, repo, metrics = get_services()
    now_iso = _utc_now_iso()
    event_id = str(uuid.uuid4())

    rl_decision = limiter.check_request(
        source_ip=source_ip,
        method=method,
        path=path,
        body_bytes=body.encode("utf-8"),
    )

    if not rl_decision.allowed:
        alert_id = str(uuid.uuid4())
        event = SecurityEvent(
            event_id=event_id,
            timestamp=now_iso,
            source_ip=source_ip,
            method=method,
            path=path,
            query_string="&".join(f"{k}={v}" for k, v in query_params.items()),
            classification=Classification.malicious,
            detection_category=rl_decision.detection_category,
            matched_categories=[rl_decision.detection_category],
            matched_rules=[],
            matched_surface=InspectionSurface.rate_limiter,
            decision=Decision.block,
            status_code=429,
            evidence=rl_decision.reason,
            ip_status=rl_decision.ip_status,
            alert_id=alert_id,
        )
        alert = AlertEvent(
            alert_id=alert_id,
            timestamp=now_iso,
            source_ip=source_ip,
            severity="high",
            category=rl_decision.detection_category,
            decision=Decision.block,
            message=rl_decision.reason,
            event_id=event_id,
        )
        repo.record_event(event)
        repo.record_alert(alert)
        for state in limiter.get_flagged_ips():
            repo.upsert_flagged_ip(state)
        metrics.record_request(event, duration_seconds=0.001)
        metrics.record_rate_limit_block(rl_decision.detection_category.value)
        metrics.record_alert(alert.severity, alert.category.value)
        return {
            "status_code": 429,
            "decision": "block",
            "classification": "malicious",
            "detection_category": rl_decision.detection_category.value,
            "matched_surface": "rate_limiter",
            "matched_rules": [],
            "ip_status": rl_decision.ip_status.value,
            "evidence": rl_decision.reason,
            "event_id": event_id,
        }

    result = engine.inspect_request(
        method=method,
        path=path,
        query_params=query_params,
        headers=headers,
        body=body,
    )

    ip_status = rl_decision.ip_status
    alert_id = None
    status_code = 200 if result.decision == Decision.allow else 403

    if result.classification in (Classification.malicious, Classification.suspicious):
        if result.decision == Decision.block:
            ip_status = limiter.record_security_violation(source_ip, result.detection_category)
        alert_id = str(uuid.uuid4())
        alert = AlertEvent(
            alert_id=alert_id,
            timestamp=now_iso,
            source_ip=source_ip,
            severity="critical" if result.classification == Classification.malicious else "medium",
            category=result.detection_category,
            decision=result.decision,
            message=f"{result.detection_category.value} detected on {result.matched_surface.value}",
            event_id=event_id,
        )
        repo.record_alert(alert)
        metrics.record_alert(alert.severity, alert.category.value)

    event = SecurityEvent(
        event_id=event_id,
        timestamp=now_iso,
        source_ip=source_ip,
        method=method,
        path=path,
        query_string="&".join(f"{k}={v}" for k, v in query_params.items()),
        classification=result.classification,
        detection_category=result.detection_category,
        matched_categories=result.matched_categories,
        matched_rules=[r.rule_id for r in result.matched_rules],
        matched_surface=result.matched_surface,
        decision=result.decision,
        status_code=status_code,
        evidence=result.evidence,
        ip_status=ip_status,
        alert_id=alert_id,
    )
    repo.record_event(event)
    for state in limiter.get_flagged_ips():
        repo.upsert_flagged_ip(state)
    metrics.record_request(event, duration_seconds=0.001)

    return {
        "status_code": status_code,
        "decision": result.decision.value,
        "classification": result.classification.value,
        "detection_category": result.detection_category.value,
        "matched_surface": result.matched_surface.value,
        "matched_rules": [r.rule_id for r in result.matched_rules],
        "ip_status": ip_status.value,
        "evidence": result.evidence,
        "event_id": event_id,
    }


PRESETS = {
    "Normal Search": ("GET", "/app/search", {"q": "python fastapi"}, {}, ""),
    "SQL Injection": ("GET", "/app/search", {"q": "' OR 1=1 --"}, {}, ""),
    "XSS": ("POST", "/app/comment", {}, {}, json.dumps({"author": "test", "comment": "<script>alert(1)</script>"})),
    "LFI": ("GET", "/app/file", {"name": "../../../../etc/passwd"}, {}, ""),
    "Directory Traversal": ("GET", "/app/files/..%2F..%2Fconfig.ini", {}, {}, ""),
    "Command Injection": ("GET", "/app/tools/ping", {"host": "127.0.0.1; cat /etc/passwd"}, {}, ""),
}


def main() -> None:
    st.set_page_config(page_title="SentinelShield WAF & IDS", page_icon="🛡️", layout="wide")
    st.markdown(
        """
        <style>
        .stApp {
            background: radial-gradient(circle at top right, #162238 0%, #0B1120 55%);
        }
        #MainMenu, footer { visibility: hidden; }
        [data-testid="stMetric"] {
            background: rgba(17, 24, 39, 0.85);
            border: 1px solid rgba(56, 189, 248, 0.22);
            border-radius: 12px;
            padding: 14px 18px;
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);
        }
        [data-testid="stMetricLabel"] {
            color: #94A3B8;
            font-size: 0.85rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }
        [data-testid="stMetricValue"] {
            color: #F8FAFC;
            font-weight: 700;
        }
        .stTabs [data-baseweb="tab-list"] {
            gap: 8px;
            background: rgba(17, 24, 39, 0.6);
            padding: 6px;
            border-radius: 10px;
            border: 1px solid rgba(148, 163, 184, 0.15);
        }
        .stTabs [data-baseweb="tab"] {
            border-radius: 8px;
            padding: 8px 18px;
            font-weight: 600;
        }
        .stTabs [aria-selected="true"] {
            background: rgba(56, 189, 248, 0.16) !important;
            color: #38BDF8 !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
    st.title("🛡️ SentinelShield — Intrusion Detection & Web Protection System")
    st.caption("Lightweight Web Application Firewall (WAF) & Security Telemetry Dashboard")

    _, engine, _, repo, _ = get_services()

    tab_workbench, tab_dashboard, tab_rules = st.tabs(
        ["🧪 Test Workbench", "📊 Security Dashboard", "📜 WAF Rules"]
    )

    with tab_workbench:
        st.subheader("Simulate HTTP Requests")
        preset_name = st.selectbox("Quick Preset", list(PRESETS.keys()))
        p_method, p_path, p_query, p_headers, p_body = PRESETS[preset_name]

        col1, col2, col3 = st.columns([1, 2, 1])
        with col1:
            method = st.selectbox("Method", ["GET", "POST"], index=0 if p_method == "GET" else 1)
        with col2:
            path = st.text_input("Path", value=p_path)
        with col3:
            source_ip = st.text_input("Source IP", value="198.51.100.10")

        query_raw = st.text_input("Query Params (JSON)", value=json.dumps(p_query))
        headers_raw = st.text_input("Custom Headers (JSON)", value=json.dumps(p_headers))
        body = st.text_area("Request Body", value=p_body, height=80)

        btn_col1, btn_col2 = st.columns(2)
        with btn_col1:
            send_one = st.button("Send Single Request", type="primary", use_container_width=True)
        with btn_col2:
            send_burst = st.button("Send Brute-Force Burst (10x)", use_container_width=True)

        if send_one or send_burst:
            try:
                q_dict = json.loads(query_raw) if query_raw.strip() else {}
                h_dict = json.loads(headers_raw) if headers_raw.strip() else {}
            except json.JSONDecodeError as exc:
                st.error(f"Invalid JSON in query/headers: {exc}")
                return

            count = 10 if send_burst else 1
            responses = [
                process_simulated_request(method, path, q_dict, h_dict, body, source_ip)
                for _ in range(count)
            ]
            last = responses[-1]
            if last["decision"] == "allow":
                st.success(f"ALLOWED (HTTP {last['status_code']}) — Normal traffic")
            else:
                st.error(
                    f"BLOCKED (HTTP {last['status_code']}) — Category: {last['detection_category']} | "
                    f"Surface: {last['matched_surface']} | IP Status: {last['ip_status']}"
                )
            st.json(last if count == 1 else {"burst_count": count, "last_response": last})

    with tab_dashboard:
        stats = repo.get_stats(window_minutes=60)
        k1, k2, k3, k4, k5 = st.columns(5)
        k1.metric("Total Requests", stats["total_requests"])
        k2.metric("Allowed", stats["allowed_requests"])
        k3.metric("Blocked", stats["blocked_requests"])
        k4.metric("Malicious", stats["malicious_requests"])
        k5.metric("Flagged IPs", stats["flagged_ips_count"])

        st.divider()
        c_left, c_right = st.columns(2)
        with c_left:
            st.subheader("Attack Category Distribution")
            cat_counts = stats.get("category_counts", {})
            if cat_counts:
                df_cat = pd.DataFrame(
                    [{"Category": k, "Count": v} for k, v in cat_counts.items()]
                ).set_index("Category")
                st.bar_chart(df_cat)
            else:
                st.info("No events recorded yet. Submit requests in the Test Workbench tab.")

        with c_right:
            st.subheader("Flagged IPs")
            flagged = repo.list_flagged_ips()
            if flagged:
                st.dataframe(pd.DataFrame(flagged), use_container_width=True)
            else:
                st.info("No flagged IPs yet.")

        st.subheader("Recent Security Events")
        events = repo.list_events(limit=50)
        if events:
            st.dataframe(pd.DataFrame(events), use_container_width=True)
        else:
            st.info("No security events logged yet.")

    with tab_rules:
        st.subheader(f"Loaded WAF Signatures ({len(engine.rules)} rules)")
        rules_rows = [
            {
                "Rule ID": r.rule_id,
                "Name": r.name,
                "Category": r.category.value,
                "Severity": r.severity,
                "Targets": ", ".join(r.targets),
                "Action": r.default_action.value,
            }
            for r in engine.rules
        ]
        st.dataframe(pd.DataFrame(rules_rows), use_container_width=True)


if __name__ == "__main__":
    main()
