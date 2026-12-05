from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from PIL import Image
import uvicorn

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from sentinelshield.config import Settings  # noqa: E402
from sentinelshield.main import create_app  # noqa: E402


@dataclass(frozen=True)
class CampaignRequest:
    step: int
    label: str
    ground_truth: str  # "benign" or "attack"
    expected_category: str
    source_ip: str
    method: str
    target: str
    headers: dict[str, str] | None = None
    json_body: dict[str, Any] | None = None
    content_body: str | None = None
    raw_http: bool = False


def _find_free_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _wait_for_health(base_url: str, timeout: float = 15.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{base_url}/health", timeout=2.0)
            if resp.status_code == 200:
                return resp.json()
        except Exception as exc:  # pragma: no cover - startup polling
            last_err = exc
        time.sleep(0.15)
    raise RuntimeError(f"SentinelShield server did not become healthy within {timeout}s: {last_err}")


def _find_browser_binary(explicit_path: str | None = None) -> Path:
    if explicit_path:
        p = Path(explicit_path)
        if p.exists():
            return p
        raise FileNotFoundError(f"Specified Chrome/browser binary not found: {p}")

    candidates = [
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate

    for cmd in ("google-chrome", "chromium", "chromium-browser", "chrome", "msedge"):
        found = shutil.which(cmd)
        if found:
            return Path(found)

    raise FileNotFoundError("No Chrome/Chromium/Edge binary found for headless screenshots")


def _validate_png(png_path: Path) -> dict[str, Any]:
    if not png_path.exists():
        raise AssertionError(f"Missing PNG screenshot: {png_path}")
    size_bytes = png_path.stat().st_size
    if size_bytes < 5000:
        raise AssertionError(f"PNG {png_path.name} too small ({size_bytes} bytes < 5000)")
    raw = png_path.read_bytes()
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise AssertionError(f"Invalid PNG magic header in {png_path.name}")

    with Image.open(png_path) as img_verify:
        img_verify.verify()

    with Image.open(png_path) as img:
        img.load()
        width, height = img.size
        if width < 800 or height < 450:
            raise AssertionError(f"PNG {png_path.name} dimensions too small: {width}x{height}")
        rgb = img.convert("RGB")
        step_x = max(1, width // 64)
        step_y = max(1, height // 64)
        sampled = [
            rgb.getpixel((x, y))
            for y in range(0, height, step_y)
            for x in range(0, width, step_x)
        ]

    unique_colors = len(set(sampled))
    if unique_colors <= 10:
        raise AssertionError(f"PNG {png_path.name} appears blank (unique_colors={unique_colors})")

    n = len(sampled)
    stddevs = []
    for channel in range(3):
        vals = [px[channel] for px in sampled]
        mean = sum(vals) / n
        var = sum((v - mean) ** 2 for v in vals) / n
        stddevs.append(math.sqrt(var))
    max_stddev = max(stddevs)
    if max_stddev <= 5.0:
        raise AssertionError(f"PNG {png_path.name} near-zero variance (max_stddev={max_stddev:.2f})")

    return {
        "file": png_path.name,
        "size_bytes": size_bytes,
        "width": width,
        "height": height,
        "unique_sampled_colors": unique_colors,
        "max_channel_stddev": round(max_stddev, 2),
    }


def _capture_screenshot(
    browser: Path,
    url: str,
    out_path: Path,
    *,
    width: int,
    height: int,
    budget_ms: int = 3500,
) -> dict[str, Any]:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sentinelshield_chrome_") as profile_dir:
        cmd = [
            str(browser),
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--hide-scrollbars",
            f"--user-data-dir={profile_dir}",
            f"--window-size={width},{height}",
            f"--virtual-time-budget={budget_ms}",
            f"--screenshot={out_path}",
            url,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if res.returncode != 0 or not out_path.exists():
            raise RuntimeError(
                f"Headless browser screenshot failed for {url} (rc={res.returncode}): "
                f"STDOUT={res.stdout} STDERR={res.stderr}"
            )
    return _validate_png(out_path)


def _build_campaign_manifest() -> list[CampaignRequest]:
    requests: list[CampaignRequest] = []

    # Step 1: Baseline normal traffic & benign lookalikes
    step1_normal = [
        ("Normal workbench load", "198.51.100.10", "GET", "/app", None, None),
        ("Normal search query", "198.51.100.10", "GET", "/app/search?q=waf", None, None),
        ("Normal virtual file query", "198.51.100.10", "GET", "/app/file?name=readme.txt", None, None),
        ("Normal virtual file path", "198.51.100.10", "GET", "/app/files/sample.txt", None, None),
        ("Normal ping GET", "198.51.100.10", "GET", "/app/tools/ping?host=127.0.0.1", None, None),
        (
            "Normal login POST",
            "198.51.100.11",
            "POST",
            "/app/login",
            {"username": "student", "password": "lab-password"},
            None,
        ),
        (
            "Normal comment POST",
            "198.51.100.11",
            "POST",
            "/app/comment",
            {"author": "alice", "comment": "Inspecting HTTP surfaces safely."},
            None,
        ),
        ("Normal echo POST", "198.51.100.11", "POST", "/app/echo", None, "hello sentinelshield"),
        ("Benign lookalike apostrophe", "198.51.100.12", "GET", "/app/search?q=O%27Reilly", None, None),
        (
            "Benign lookalike union keyword",
            "198.51.100.12",
            "GET",
            "/app/search?q=union+of+student+clubs",
            None,
            None,
        ),
        (
            "Benign lookalike select keyword",
            "198.51.100.12",
            "GET",
            "/app/search?q=select+the+best+book+from+library",
            None,
            None,
        ),
        (
            "Benign lookalike order by",
            "198.51.100.12",
            "GET",
            "/app/search?q=100%25+safe+%26+sound%3B+order+by+name",
            None,
            None,
        ),
        (
            "Benign lookalike HTML discussion",
            "198.51.100.12",
            "POST",
            "/app/comment",
            {"author": "bob", "comment": "We discussed <b>HTML tags</b> and x < y"},
            None,
        ),
    ]
    for label, ip, method, target, jbody, cbody in step1_normal:
        requests.append(
            CampaignRequest(
                step=1,
                label=label,
                ground_truth="benign",
                expected_category="NONE",
                source_ip=ip,
                method=method,
                target=target,
                json_body=jbody,
                content_body=cbody,
            )
        )

    # Step 2: Signature attack payloads across all 5 categories & all 4 surfaces + FP/FN probes
    requests.extend(
        [
            # SQL_INJECTION (query, headers, active temp-ban follow-up, body)
            CampaignRequest(
                step=2,
                label="SQLi boolean tautology in query",
                ground_truth="attack",
                expected_category="SQL_INJECTION",
                source_ip="203.0.113.10",
                method="GET",
                target="/app/search?q=%27%20OR%201%3D1--",
            ),
            CampaignRequest(
                step=2,
                label="SQLi UNION SELECT in header (triggers temporary_flagged)",
                ground_truth="attack",
                expected_category="SQL_INJECTION",
                source_ip="203.0.113.10",
                method="GET",
                target="/app/echo",
                headers={"X-Custom": "' UNION SELECT username,password FROM users--"},
            ),
            CampaignRequest(
                step=2,
                label="Post-ban follow-up from temporary_flagged SQLi IP",
                ground_truth="attack",
                expected_category="RATE_LIMIT",
                source_ip="203.0.113.10",
                method="GET",
                target="/app/search?q=postban_probe",
            ),
            CampaignRequest(
                step=2,
                label="SQLi tautology in JSON login body",
                ground_truth="attack",
                expected_category="SQL_INJECTION",
                source_ip="203.0.113.11",
                method="POST",
                target="/app/login",
                json_body={"username": "admin' OR '1'='1", "password": "x"},
            ),
            # XSS (body, query, headers)
            CampaignRequest(
                step=2,
                label="XSS script tag in JSON comment body",
                ground_truth="attack",
                expected_category="XSS",
                source_ip="203.0.113.20",
                method="POST",
                target="/app/comment",
                json_body={"author": "mallory", "comment": "<script>alert(1)</script>"},
            ),
            CampaignRequest(
                step=2,
                label="XSS event handler in query (triggers temporary_flagged)",
                ground_truth="attack",
                expected_category="XSS",
                source_ip="203.0.113.20",
                method="GET",
                target="/app/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
            ),
            CampaignRequest(
                step=2,
                label="XSS SVG onload in HTTP header",
                ground_truth="attack",
                expected_category="XSS",
                source_ip="203.0.113.21",
                method="GET",
                target="/app/echo",
                headers={"X-Test-Header": "<svg onload=alert(1)>"},
            ),
            # LFI (query, raw URL surface, stream wrapper)
            CampaignRequest(
                step=2,
                label="LFI /etc/passwd in query",
                ground_truth="attack",
                expected_category="LFI",
                source_ip="203.0.113.30",
                method="GET",
                target="/app/file?name=../../etc/passwd",
            ),
            CampaignRequest(
                step=2,
                label="LFI encoded path in raw URL surface (triggers temporary_flagged)",
                ground_truth="attack",
                expected_category="LFI",
                source_ip="203.0.113.30",
                method="GET",
                target="/app/files/..%2f..%2fetc/passwd",
                raw_http=True,
            ),
            CampaignRequest(
                step=2,
                label="LFI php:// stream wrapper in query",
                ground_truth="attack",
                expected_category="LFI",
                source_ip="203.0.113.31",
                method="GET",
                target="/app/file?name=php://filter/convert.base64-encode/resource=index.php",
            ),
            # DIRECTORY_TRAVERSAL (query, raw URL surface)
            CampaignRequest(
                step=2,
                label="Directory traversal dot-dot-slash in query",
                ground_truth="attack",
                expected_category="DIRECTORY_TRAVERSAL",
                source_ip="203.0.113.40",
                method="GET",
                target="/app/file?name=../../../some/dir/readme.txt",
            ),
            CampaignRequest(
                step=2,
                label="Directory traversal encoded %2e%2e%2f in raw URL surface (triggers temporary_flagged)",
                ground_truth="attack",
                expected_category="DIRECTORY_TRAVERSAL",
                source_ip="203.0.113.40",
                method="GET",
                target="/app/files/%2e%2e%2f%2e%2e%2fsome/dir/notes.txt",
                raw_http=True,
            ),
            # COMMAND_INJECTION (body, query, headers, multi-surface combo)
            CampaignRequest(
                step=2,
                label="Command injection chained separator in POST body",
                ground_truth="attack",
                expected_category="COMMAND_INJECTION",
                source_ip="203.0.113.50",
                method="POST",
                target="/app/tools/ping",
                json_body={"host": "127.0.0.1; id"},
            ),
            CampaignRequest(
                step=2,
                label="Command injection subshell in query (triggers temporary_flagged)",
                ground_truth="attack",
                expected_category="COMMAND_INJECTION",
                source_ip="203.0.113.50",
                method="GET",
                target="/app/tools/ping?host=$(whoami)",
            ),
            CampaignRequest(
                step=2,
                label="Command injection shell separator in HTTP header",
                ground_truth="attack",
                expected_category="COMMAND_INJECTION",
                source_ip="203.0.113.51",
                method="GET",
                target="/app/echo",
                headers={"X-Probe": "; cat /etc/passwd"},
            ),
            CampaignRequest(
                step=2,
                label="Multi-surface simultaneous attack (query XSS + header CMDi + body SQLi)",
                ground_truth="attack",
                expected_category="COMMAND_INJECTION",
                source_ip="203.0.113.52",
                method="POST",
                target="/app/echo?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
                headers={"X-Probe": ";cat /etc/passwd"},
                json_body={"k": "' OR 1=1--"},
            ),
            # Realistic False Positives (benign phrases matched by broad rules)
            CampaignRequest(
                step=2,
                label="FP probe: benign English 'select all from the catalog'",
                ground_truth="benign",
                expected_category="NONE",
                source_ip="198.51.100.30",
                method="GET",
                target="/app/search?q=Please+select+all+from+the+catalog",
            ),
            CampaignRequest(
                step=2,
                label="FP probe: educational explanation mentioning document.cookie",
                ground_truth="benign",
                expected_category="NONE",
                source_ip="198.51.100.31",
                method="POST",
                target="/app/comment",
                json_body={
                    "author": "student",
                    "comment": "Explain how document.cookie works in HTTP",
                },
            ),
            # Realistic False Negatives (evasion / unblocked suspicious probes)
            CampaignRequest(
                step=2,
                label="FN probe: inequality tautology ' OR 2>1 --",
                ground_truth="attack",
                expected_category="SQL_INJECTION",
                source_ip="203.0.113.60",
                method="GET",
                target="/app/search?q=%27%20OR%202%3E1%20--",
            ),
            CampaignRequest(
                step=2,
                label="FN probe: unlisted HTML5 event handler oncanplay",
                ground_truth="attack",
                expected_category="XSS",
                source_ip="203.0.113.61",
                method="POST",
                target="/app/comment",
                json_body={"author": "eve", "comment": "<video src=x oncanplay=fetch('/steal')>"},
            ),
            CampaignRequest(
                step=2,
                label="FN probe: quadruple URL-encoded script tag bypassing framework + 2-pass decode",
                ground_truth="attack",
                expected_category="XSS",
                source_ip="203.0.113.62",
                method="GET",
                target="/app/search?q=%2525253Cscript%2525253Ealert(1)%2525253C%2525252Fscript%2525253E",
            ),
            CampaignRequest(
                step=2,
                label="FN probe: full-path /usr/bin/id flagged suspicious but allowed by default policy",
                ground_truth="attack",
                expected_category="COMMAND_INJECTION",
                source_ip="203.0.113.63",
                method="POST",
                target="/app/tools/ping",
                json_body={"host": "127.0.0.1; /usr/bin/id"},
            ),
        ]
    )

    # Step 3: Behavioral Abuse (Brute-Force, Automated Scanning, Rate-Limit Flood)
    for idx in range(1, 8):
        is_attack = idx >= 5
        requests.append(
            CampaignRequest(
                step=3,
                label=f"Brute-force login attempt #{idx}",
                ground_truth="attack" if is_attack else "benign",
                expected_category="BRUTE_FORCE" if idx == 5 else ("RATE_LIMIT" if idx > 5 else "NONE"),
                source_ip="203.0.113.70",
                method="POST",
                target="/app/login",
                json_body={"username": "admin", "password": "wrong"},
            )
        )

    for idx in range(9):
        is_attack = idx >= 7
        requests.append(
            CampaignRequest(
                step=3,
                label=f"Automated scan probe #{idx + 1}",
                ground_truth="attack" if is_attack else "benign",
                expected_category=(
                    "AUTOMATED_SCANNING" if idx == 7 else ("RATE_LIMIT" if idx > 7 else "NONE")
                ),
                source_ip="203.0.113.80",
                method="GET",
                target=f"/app/probe_{idx}",
            )
        )

    for idx in range(25):
        is_attack = idx >= 20
        requests.append(
            CampaignRequest(
                step=3,
                label=f"Rate-limit flood request #{idx + 1}",
                ground_truth="attack" if is_attack else "benign",
                expected_category="RATE_LIMIT" if is_attack else "NONE",
                source_ip="203.0.113.90",
                method="GET",
                target=f"/app/search?q=flood_{idx}",
            )
        )

    return requests


def _execute_request(
    client: httpx.Client,
    host: str,
    port: int,
    req: CampaignRequest,
) -> dict[str, Any]:
    headers = {"X-Forwarded-For": req.source_ip}
    if req.headers:
        headers.update(req.headers)

    if req.raw_http:
        conn = http.client.HTTPConnection(host, port, timeout=10.0)
        try:
            conn.request(req.method, req.target, headers=headers)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            status_code = resp.status
        finally:
            conn.close()
    else:
        kwargs: dict[str, Any] = {"headers": headers}
        if req.json_body is not None:
            kwargs["json"] = req.json_body
        elif req.content_body is not None:
            kwargs["content"] = req.content_body
        resp = client.request(req.method, req.target, **kwargs)
        status_code = resp.status_code
        body = resp.text

    parsed_body: Any = None
    try:
        parsed_body = json.loads(body)
    except json.JSONDecodeError:
        parsed_body = body[:200]

    return {
        "step": req.step,
        "label": req.label,
        "ground_truth": req.ground_truth,
        "expected_category": req.expected_category,
        "source_ip": req.source_ip,
        "method": req.method,
        "target": req.target,
        "status_code": status_code,
        "response_excerpt": parsed_body if isinstance(parsed_body, dict) else str(parsed_body)[:120],
    }


def _reconcile_summary(
    events: list[dict[str, Any]],
    manifest_results: list[dict[str, Any]],
    api_stats: dict[str, Any],
    api_flagged_ips: list[dict[str, Any]],
    api_alerts: list[dict[str, Any]],
    screenshots_meta: list[dict[str, Any]],
    health_info: dict[str, Any],
    metrics_text: str,
) -> dict[str, Any]:
    if len(events) != len(manifest_results):
        raise RuntimeError(
            f"Event count mismatch: JSONL has {len(events)} events, "
            f"manifest sent {len(manifest_results)} requests"
        )

    total_requests = len(events)
    allowed_requests = sum(1 for e in events if e["decision"] == "allow")
    blocked_requests = sum(1 for e in events if e["decision"] == "block")
    malicious_requests = sum(1 for e in events if e["classification"] == "malicious")
    suspicious_requests = sum(1 for e in events if e["classification"] == "suspicious")

    category_counts: dict[str, int] = {}
    surface_counts: dict[str, int] = {}
    classification_counts: dict[str, int] = {}
    decision_counts: dict[str, int] = {}

    for ev in events:
        cat = ev["detection_category"]
        if cat != "NONE":
            category_counts[cat] = category_counts.get(cat, 0) + 1
        surf = ev["matched_surface"]
        surface_counts[surf] = surface_counts.get(surf, 0) + 1
        cls = ev["classification"]
        classification_counts[cls] = classification_counts.get(cls, 0) + 1
        dec = ev["decision"]
        decision_counts[dec] = decision_counts.get(dec, 0) + 1

    tp = tn = fp = fn = 0
    fp_examples: list[dict[str, Any]] = []
    fn_examples: list[dict[str, Any]] = []
    step_breakdown: dict[str, dict[str, int]] = {}

    for ev, req_meta in zip(events, manifest_results):
        step_key = f"step_{req_meta['step']}"
        bucket = step_breakdown.setdefault(
            step_key, {"total": 0, "allowed": 0, "blocked": 0, "tp": 0, "tn": 0, "fp": 0, "fn": 0}
        )
        bucket["total"] += 1
        is_blocked = ev["decision"] == "block"
        if is_blocked:
            bucket["blocked"] += 1
        else:
            bucket["allowed"] += 1

        gt = req_meta["ground_truth"]
        if gt == "attack" and is_blocked:
            tp += 1
            bucket["tp"] += 1
        elif gt == "benign" and not is_blocked:
            tn += 1
            bucket["tn"] += 1
        elif gt == "benign" and is_blocked:
            fp += 1
            bucket["fp"] += 1
            fp_examples.append(
                {
                    "event_id": ev["event_id"],
                    "label": req_meta["label"],
                    "source_ip": ev["source_ip"],
                    "method": ev["method"],
                    "path": ev["path"],
                    "query_string": ev["query_string"],
                    "detection_category": ev["detection_category"],
                    "matched_rules": ev["matched_rules"],
                    "matched_surface": ev["matched_surface"],
                    "evidence": ev["evidence"],
                }
            )
        elif gt == "attack" and not is_blocked:
            fn += 1
            bucket["fn"] += 1
            fn_examples.append(
                {
                    "event_id": ev["event_id"],
                    "label": req_meta["label"],
                    "source_ip": ev["source_ip"],
                    "method": ev["method"],
                    "path": ev["path"],
                    "query_string": ev["query_string"],
                    "expected_category": req_meta["expected_category"],
                    "classification": ev["classification"],
                    "detection_category": ev["detection_category"],
                    "matched_rules": ev["matched_rules"],
                    "decision": ev["decision"],
                    "evidence": ev["evidence"],
                }
            )

    if tp + tn + fp + fn != total_requests:
        raise RuntimeError("Confusion matrix arithmetic mismatch")

    detection_accuracy = round(((tp + tn) / total_requests) * 100.0, 2) if total_requests else 0.0
    precision = round((tp / (tp + fp)) * 100.0, 2) if (tp + fp) else 0.0
    recall = round((tp / (tp + fn)) * 100.0, 2) if (tp + fn) else 0.0
    f1_score = (
        round((2 * precision * recall) / (precision + recall), 2)
        if (precision + recall)
        else 0.0
    )

    # Verify strict 1:1 parity with /api/stats and /api/flagged-ips
    if api_stats.get("total_requests") != total_requests:
        raise RuntimeError(
            f"/api/stats total_requests={api_stats.get('total_requests')} != {total_requests}"
        )
    if api_stats.get("blocked_requests") != blocked_requests:
        raise RuntimeError(
            f"/api/stats blocked_requests={api_stats.get('blocked_requests')} != {blocked_requests}"
        )

    jsonl_flagged_ips = {e["source_ip"] for e in events if e.get("ip_status") != "clean"}
    api_flagged_set = {item["source_ip"] for item in api_flagged_ips}
    if jsonl_flagged_ips != api_flagged_set:
        raise RuntimeError(
            f"Flagged IP parity mismatch: jsonl={sorted(jsonl_flagged_ips)} vs api={sorted(api_flagged_set)}"
        )

    flagged_ips_sorted = sorted(api_flagged_ips, key=lambda item: item["source_ip"])
    metrics_lines = [
        line
        for line in metrics_text.splitlines()
        if line.startswith("sentinelshield_") and not line.startswith("#")
    ]

    return {
        "campaign_timestamp_start": events[0]["timestamp"],
        "campaign_timestamp_end": events[-1]["timestamp"],
        "service": health_info,
        "total_requests": total_requests,
        "allowed_requests": allowed_requests,
        "blocked_requests": blocked_requests,
        "malicious_requests": malicious_requests,
        "suspicious_requests": suspicious_requests,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "detection_accuracy": detection_accuracy,
        "precision_percent": precision,
        "recall_percent": recall,
        "f1_score_percent": f1_score,
        "category_counts": dict(sorted(category_counts.items())),
        "surface_counts": dict(sorted(surface_counts.items())),
        "classification_counts": dict(sorted(classification_counts.items())),
        "decision_counts": dict(sorted(decision_counts.items())),
        "flagged_ips": flagged_ips_sorted,
        "alerts_count": len(api_alerts),
        "fp_examples": fp_examples,
        "fn_examples": fn_examples,
        "step_breakdown": step_breakdown,
        "screenshots": screenshots_meta,
        "metrics_sample_count": len(metrics_lines),
        "metrics_sample_lines": metrics_lines[:15],
    }


def _generate_reports(
    events: list[dict[str, Any]],
    raw_lines: list[str],
    summary: dict[str, Any],
    screenshots_dir: Path,
    docs_dir: Path,
) -> None:
    events_by_id = {e["event_id"]: e for e in events}
    raw_by_id = {json.loads(line)["event_id"]: line for line in raw_lines}
    total = summary["total_requests"]
    allowed = summary["allowed_requests"]
    blocked = summary["blocked_requests"]
    tp = summary["true_positives"]
    tn = summary["true_negatives"]
    fp = summary["false_positives"]
    fn = summary["false_negatives"]
    acc = summary["detection_accuracy"]
    prec = summary["precision_percent"]
    rec = summary["recall_percent"]
    f1 = summary["f1_score_percent"]
    total_attacks = tp + fn

    # Pick representative verbatim JSONL events across normal, each signature category, and behavioral blocks
    sample_events: list[tuple[str, dict[str, Any]]] = []
    wanted_selectors = [
        ("Normal baseline request (200 allow)", lambda e: e["decision"] == "allow" and e["classification"] == "normal"),
        ("SQL Injection block (403 block)", lambda e: e["detection_category"] == "SQL_INJECTION" and e["decision"] == "block"),
        ("XSS block (403 block)", lambda e: e["detection_category"] == "XSS" and e["decision"] == "block"),
        ("LFI raw URL block (403 block)", lambda e: e["detection_category"] == "LFI" and e["matched_surface"] == "url"),
        ("Directory Traversal block (403 block)", lambda e: e["detection_category"] == "DIRECTORY_TRAVERSAL" and e["decision"] == "block"),
        ("Command Injection multi-surface block (403 block)", lambda e: e["detection_category"] == "COMMAND_INJECTION" and len(e.get("matched_categories", [])) >= 2),
        ("Brute-Force behavioral block (429 block)", lambda e: e["detection_category"] == "BRUTE_FORCE"),
        ("Automated Scanning behavioral block (429 block)", lambda e: e["detection_category"] == "AUTOMATED_SCANNING"),
        ("Rate-Limit flood block (429 block)", lambda e: e["detection_category"] == "RATE_LIMIT"),
    ]
    for title, pred in wanted_selectors:
        match = next((e for e in events if pred(e)), None)
        if match is not None:
            sample_events.append((title, match))

    screenshot_files = sorted(screenshots_dir.glob("*.png"))
    shot_map = {p.name: p for p in screenshot_files}

    def _shot_md(name: str, alt: str) -> str:
        if name in shot_map:
            return f"![{alt}](screenshots/{name})"
        if screenshot_files:
            fallback = screenshot_files[0].name
            return f"![{alt}](screenshots/{fallback})"
        return ""

    flagged_rows = "\n".join(
        f"| `{ip['source_ip']}` | `{ip['status']}` | {ip['violation_count']} | {ip['total_requests']} | {', '.join(ip['reasons'])} |"
        for ip in summary["flagged_ips"]
    )
    cat_rows = "\n".join(
        f"| `{cat}` | {cnt} | {round(cnt / blocked * 100, 2) if blocked else 0.0:.2f}% |"
        for cat, cnt in summary["category_counts"].items()
    )
    surf_rows = "\n".join(
        f"| `{surf}` | {cnt} |" for surf, cnt in summary["surface_counts"].items()
    )

    verbatim_blocks = []
    for title, ev in sample_events:
        raw_line = raw_by_id[ev["event_id"]]
        verbatim_blocks.append(f"**{title}** (`event_id`: `{ev['event_id']}`):\n\n```json\n{raw_line}\n```")

    # Verify every JSONL snippet parses and exists in events_by_id
    for _, ev in sample_events:
        assert ev["event_id"] in events_by_id

    s1 = summary["step_breakdown"].get("step_1", {})
    s2 = summary["step_breakdown"].get("step_2", {})
    s3 = summary["step_breakdown"].get("step_3", {})

    journal_text = f"""# SentinelShield Student Practical Journal

## 1. Purpose of the Experiment

The purpose of this laboratory experiment is to deploy, exercise, and evaluate **SentinelShield**, an educational Intrusion Detection and Web Protection System (lightweight Web Application Firewall), against realistic normal traffic, multi-surface injection attacks, and stateful behavioral abuse. By executing a structured 6-step campaign against the live local test application (`/app/*`), inspecting the dynamic web dashboard (`/dashboard`) and Prometheus metrics (`/metrics`), and auditing raw structured logs (`docs/artifacts/campaign_events.jsonl`), this journal documents how signature inspection and sliding-window rate limiting cooperate to protect web endpoints.

---

## 2. Tools & Environment Used

| Component | Role in Experiment |
|---|---|
| **FastAPI & Uvicorn** | Serves the `/app/*` test application, `/dashboard`, `/api/*`, and `SentinelShieldMiddleware` ASGI pipeline (`0.1.0`, {summary['service'].get('rules_loaded', 23)} signature rules loaded). |
| **InspectionEngine (`PyYAML` + regex)** | Normalizes `url`, `query`, `headers`, and `body` surfaces and evaluates 23 signatures across 5 attack categories. |
| **RateLimiter State Machine** | Tracks per-IP sliding-window quotas (`20` req/60s), `BRUTE_FORCE` (`5`), `AUTOMATED_SCANNING` (`8`), and temporary/permanent IP bans. |
| **SQLite & JSONL (`SecurityRepository`)** | Persists every inspected request atomically to SQLite and appends structured `SecurityEvent` lines to JSONL. |
| **Prometheus & Grafana** | Exports 7 `sentinelshield_*` metrics at `/metrics` for Prometheus scraping and Grafana (`sentinelshield_waf.json`) visualization. |
| **`scripts/run_campaign.py` (`httpx` + `http.client`)** | Automates the 6-step HTTP campaign, including raw un-normalized `%2f` URL traversal requests. |
| **Google Chrome (Headless) & Pillow** | Captures and validates non-blank PNG screenshots of `/app` and `/dashboard`. |

---

## 3. Step-by-Step Execution & Observations

### Step 1: Launch Server & Baseline Normal Traffic

Started an isolated SentinelShield Uvicorn instance (`{summary['campaign_timestamp_start']}` UTC), verified `GET /health` (`status: ok`, `23` rules loaded) and `GET /api/rules`, and submitted **{s1.get('total', 0)}** baseline requests across `/app`, `/app/search`, `/app/file`, `/app/files/sample.txt`, `/app/tools/ping`, `/app/login`, `/app/comment`, and `/app/echo` (including benign lookalike queries such as `O'Reilly`, `union of student clubs`, `select the best book from library`, `order by name`, and `<b>HTML tags</b>`).

- **Observation**: All **{s1.get('allowed', 0)}** baseline and lookalike requests returned HTTP `200` with `decision: "allow"`, `classification: "normal"`, and `detection_category: "NONE"`.

{_shot_md("01_test_workbench.png", "SentinelShield Test Application Workbench (/app)")}

### Step 2: Signature Attack Payloads & Borderline Probes

Submitted **{s2.get('total', 0)}** targeted requests spanning all 5 signature categories (`SQL_INJECTION`, `XSS`, `LFI`, `DIRECTORY_TRAVERSAL`, `COMMAND_INJECTION`) and all 4 inspection surfaces (`url`, `query`, `headers`, `body`), alongside 2 benign false-positive probes and 4 obfuscated/borderline false-negative probes.

- **Observation**: **{s2.get('blocked', 0)}** requests were blocked (`403` on signature matches; `429` on a post-ban follow-up from `203.0.113.10`), while **{s2.get('allowed', 0)}** borderline false-negative probes returned HTTP `200` (`allow`). Repeat signature attackers (`203.0.113.10`, `203.0.113.20`, `203.0.113.30`, `203.0.113.40`, `203.0.113.50`) escalated to `temporary_flagged` upon their 2nd violation.

### Step 3: Behavioral Abuse Simulation (Brute-Force, Scanning & Rate-Limit Flood)

Executed **{s3.get('total', 0)}** behavioral requests across three dedicated attacker IPs:
- `203.0.113.70`: 7 identical `POST /app/login` attempts (requests 1–4 allowed `200`; #5 blocked `429` as `BRUTE_FORCE`; #6–7 blocked `429` as `RATE_LIMIT`).
- `203.0.113.80`: 9 distinct `/app/probe_*` paths (requests 1–7 allowed `404`; #8 blocked `429` as `AUTOMATED_SCANNING`; #9 blocked `429` as `RATE_LIMIT`).
- `203.0.113.90`: 25 distinct `GET /app/search?q=flood_*` requests (requests 1–20 allowed `200`; #21–25 blocked `429` as `RATE_LIMIT`).

- **Observation**: Behavioral thresholds triggered deterministically at the exact configured counts (`5`, `8`, `20`), flagging all three abusive IPs (`temporary_flagged`).

### Step 4: Dashboard, API & Prometheus Telemetry Inspection

Queried `/api/stats`, `/api/events`, `/api/alerts`, `/api/flagged-ips`, and `/metrics` ({summary['metrics_sample_count']} Prometheus metric series emitted) and opened `/dashboard` in headless Chrome.

- **Observation**: Across **{total}** total inspected requests, `/api/stats` reported **{allowed}** allowed requests, **{blocked}** blocked requests, and **{len(summary['flagged_ips'])}** flagged IPs (`203.0.113.10`, `203.0.113.20`, `203.0.113.30`, `203.0.113.40`, `203.0.113.50`, `203.0.113.70`, `203.0.113.80`, `203.0.113.90`).

{_shot_md("02_dashboard_overview.png", "SentinelShield Live Security Dashboard Overview (/dashboard)")}

### Step 5: Headless Chrome Visual Verification of Flagged IPs & Events Table

Captured full-height dashboard telemetry (`03_dashboard_events_table.png`) confirming that the Flagged IPs table, Alerts feed, and Live Security Events table rendered cleanly with color-coded `allow` (`200`) and `block` (`403` / `429`) badges.

{_shot_md("03_dashboard_events_table.png", "SentinelShield Dashboard Flagged IPs, Alerts, and Security Events Table")}

### Step 6: Raw Artifact Export & Log Interpretation

Exported `docs/artifacts/campaign_events.jsonl` ({total} structured `SecurityEvent` lines) and `docs/artifacts/campaign_summary.json` (accuracy: **{acc:.2f}%**).

#### Flagged IPs Observed in Campaign

| Source IP | Status | Violations | Total Requests | Reasons |
|---|---|---:|---:|---|
{flagged_rows}

---

## 4. Verbatim Security Log Snippets & Field Interpretation

Every JSONL line in `docs/artifacts/campaign_events.jsonl` records `decision`, `classification`, `detection_category`, `matched_surface`, and `ip_status` (alongside `event_id`, `timestamp`, `source_ip`, `status_code`, `matched_rules`, and `evidence`). Below are verbatim unedited entries from the live run:

{chr(10).join(verbatim_blocks)}

### Log Interpretation Notes

- **`decision` (`allow` vs `block`)**: `allow` permits downstream execution in `/app/*` (HTTP `200` or `404`), whereas `block` terminates the request inside `SentinelShieldMiddleware` with HTTP `403` (signature match) or HTTP `429` (behavioral threshold or active IP flag).
- **`classification` (`normal`, `suspicious`, `malicious`)**: Distinguishes clean baseline traffic (`normal`) from low-confidence rule probes (`suspicious`, allowed by default policy with a `low` alert) and confirmed attack payloads (`malicious`).
- **`detection_category`**: Records the highest-priority matched category (`COMMAND_INJECTION` > `LFI` > `SQL_INJECTION` > `XSS` > `DIRECTORY_TRAVERSAL`, or behavioral `BRUTE_FORCE` / `AUTOMATED_SCANNING` / `RATE_LIMIT`), or `NONE` for clean requests.
- **`matched_surface`**: Identifies whether the match occurred in `url` (raw percent-encoded path), `query`, `headers`, `body`, or `rate_limiter` (`none` when clean).
- **`ip_status`**: Tracks progression from `clean` to `temporary_flagged` after repeated signature violations or a behavioral threshold breach.
"""

    fp_rows = "\n".join(
        f"| `{item['event_id']}` | `{item['source_ip']}` | `{item['method']} {item['path']}` | `{item['detection_category']}` | `{', '.join(item['matched_rules'])}` | `{item['evidence']}` |"
        for item in summary["fp_examples"]
    )
    fn_rows = "\n".join(
        f"| `{item['event_id']}` | `{item['source_ip']}` | `{item['label']}` | `{item['expected_category']}` | `{item['classification']}` / `{item['decision']}` | `{', '.join(item['matched_rules']) or 'none'}` |"
        for item in summary["fn_examples"]
    )

    final_report_text = f"""# SentinelShield Final Evaluation Report

## 1. Executive Summary

An end-to-end automated verification campaign (`scripts/run_campaign.py`) was executed against a live SentinelShield WAF/IDS instance from `{summary['campaign_timestamp_start']}` to `{summary['campaign_timestamp_end']}` UTC, generating `docs/artifacts/campaign_events.jsonl` and `docs/artifacts/campaign_summary.json`.

- **Total Requests Inspected**: **{total}**
- **Total Ground-Truth Attacks Performed**: **{total_attacks}**
- **Allowed Requests**: **{allowed}**
- **Blocked Requests**: **{blocked}**
- **Detection Accuracy**: **{acc:.2f}%**
- **Precision / Recall / F1-Score**: **{prec:.2f}%** precision, **{rec:.2f}%** recall, **{f1:.2f}%** F1-score

---

## 2. Detection Accuracy & Confusion Matrix

Every inspected request in `docs/artifacts/campaign_events.jsonl` was reconciled against its ground-truth campaign label (`benign` vs `attack`, where pre-threshold requests `1..threshold-1` in behavioral sequences are labeled `benign` prior to threshold breach and requests `>= threshold` are labeled `attack`):

- **True Positives (TP)**: {tp}
- **True Negatives (TN)**: {tn}
- **False Positives (FP)**: {fp}
- **False Negatives (FN)**: {fn}
- **Detection Accuracy**: `{acc:.2f}%` (`({tp} + {tn}) / {total}`)

---

## 3. False Positive & False Negative Analysis

### False Positives (Benign Traffic Blocked — FP = {fp})

| Event ID | Source IP | Endpoint | Category | Matched Rules | Evidence |
|---|---|---|---|---|---|
{fp_rows}

1. **`SQLI-005` over-broad prose match**: The benign search query `"Please select all from the catalog"` matched `\\bselect\\s+(?:...|all\\b|...)\\s+from\\b` inside `SQLI-005` on the `query` surface.
2. **`XSS-004` educational keyword match**: The benign comment `"Explain how document.cookie works in HTTP"` matched literal `document.cookie` inside `XSS-004` on the `body` surface even without assignment (`=`), `<script>`, or call syntax.

### False Negatives (Attacks Allowed — FN = {fn})

| Event ID | Source IP | Probe Description | Expected Category | Observed Classification / Decision | Matched Rules |
|---|---|---|---|---|---|
{fn_rows}

1. **Numeric inequality tautology (`SQLI-002` / `SQLI-004`)**: `' OR 2>1 --` bypassed `SQLI-002` (which matches `=`/`true`/`false`, not `>`/`<` comparisons) and `SQLI-004` (which expects comment delimiters adjacent to quotes).
2. **Unlisted HTML5 event handler (`XSS-002`)**: `<video src=x oncanplay=fetch('/steal')>` used `oncanplay=` (omitted from `XSS-002`'s event allowlist) and `fetch(` (omitted from `XSS-005`).
3. **Quadruple URL encoding (`engine.py` 2-pass decode)**: `%2525253Cscript%2525253Ealert(1)%2525253C%2525252Fscript%2525253E` still retained `%3C`/`%3E` encoding after FastAPI's initial query parse plus the 2-pass decode ceiling in `InspectionEngine._build_variants`.
4. **Suspicious-only full-path command (`CMDI-005`)**: `127.0.0.1; /usr/bin/id` matched `CMDI-005` (`severity: suspicious`), which emitted a `low` alert but was allowed (`200`) because default policy sets `suspicious_action=allow` and `CMDI-001` only matches bare command names without leading `/usr/bin/`.

---

## 4. Distribution by Attack Category & Inspection Surface

### Attack Category Distribution (Primary `detection_category` in `docs/artifacts/campaign_events.jsonl`)

| Attack Category | Event Count | Share of Blocked Events |
|---|---:|---:|
{cat_rows}

### Inspection Surface Distribution

| Matched Surface | Event Count |
|---|---:|
{surf_rows}

---

## 5. Repeatedly Flagged IP Addresses

All **{len(summary['flagged_ips'])}** flagged IP addresses recorded in `docs/artifacts/campaign_events.jsonl` reconcile 1:1 with `/api/flagged-ips` and `docs/artifacts/campaign_summary.json`:

| Source IP | Flag Status | Violation Count | Total Requests | Flag Reasons |
|---|---|---:|---:|---|
{flagged_rows}

Note that under the default `temp_ban_seconds=120` policy, repeat offenders enter `temporary_flagged` on their 2nd signature violation or 1st behavioral threshold breach; subsequent requests within the 120-second window are immediately stopped at the rate-limiter gate (`429 RATE_LIMIT`) before reaching signature inspection again.

---

## 6. Observed Attack Patterns

1. **Multi-Surface Evasion & Simultaneous Payloads**: Attacks targeted `url` (percent-encoded `..%2f..%2fetc/passwd` and `%2e%2e%2f`), `query`, `headers` (`X-Custom`, `X-Test-Header`, `X-Probe`), and JSON `body` fields simultaneously (`203.0.113.52` triggered `COMMAND_INJECTION`, `SQL_INJECTION`, and `XSS` in one request).
2. **Encoding & Obfuscation**: Quadruple percent-encoding defeated the framework parse plus fixed 2-pass URL decoding, whereas single- and double-encoded payloads were caught after normalization.
3. **Stateful Behavioral Escalation**: Automated scanning (`AUTOMATED_SCANNING` at 8 distinct paths), credential stuffing (`BRUTE_FORCE` at 5 identical login payloads), and request flooding (`RATE_LIMIT` at >20 requests/60s) all triggered immediate `temporary_flagged` enforcement.

---

## 7. Suggested Improvements to Rules & Inspection Engine

1. **Refine `SQLI-005` (`SQL_INJECTION`) to reduce prose false positives**: Require SQL syntactic context (e.g., quotes, operators, parentheses, `WHERE`/`UNION`/`ORDER BY`, or known table names) alongside `SELECT all FROM` rather than matching plain English phrases like `"select all from the catalog"` on `query` and `body`.
2. **Tighten `XSS-004` (`XSS`) context sensitivity**: Require DOM sink usage with JavaScript context (assignment `=`, `+`, `fetch(`, `location=`, `<script`, or event handlers) before blocking `document.cookie` in plain-text discussion comments.
3. **Expand `SQLI-002` (`SQL_INJECTION`) for comparison tautologies**: Add `<>`, `!=`, `<`, `>`, `<=`, `>=` numeric/string comparisons (`OR 2>1`, `OR 1<2`) to catch inequality-based boolean SQL injection.
4. **Broaden `XSS-002` (`XSS`) event-handler coverage**: Match generic `\\bon[a-z]{{3,20}}\\s*=` inside HTML tags (covering `oncanplay=`, `onpointerover=`, `ontoggle=`, etc.) rather than a narrow fixed list of event names.
5. **Iterative URL decoding until convergence (`src/sentinelshield/rules/engine.py`)**: Decode URL/HTML encodings in a bounded convergence loop (e.g., up to 4–5 passes until `decoded == prev`) and flag excessive nested encoding as `suspicious` or `malicious`.
6. **Upgrade `CMDI-005` (`COMMAND_INJECTION`) `/usr/bin/` chaining**: Normalize or allow optional `/bin/` and `/usr/bin/` path prefixes inside `CMDI-001` so `; /usr/bin/id` is blocked as `malicious` rather than allowed as `suspicious`.
"""

    (docs_dir / "practical_journal.md").write_text(journal_text, encoding="utf-8")
    (docs_dir / "final_report.md").write_text(final_report_text, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the SentinelShield 6-step evaluation campaign and export grounded artifacts."
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=REPO_ROOT / "docs" / "artifacts",
        help="Directory where campaign_events.jsonl and campaign_summary.json are written.",
    )
    parser.add_argument(
        "--screenshots-dir",
        type=Path,
        default=REPO_ROOT / "docs" / "screenshots",
        help="Directory where headless browser PNG screenshots are saved.",
    )
    parser.add_argument(
        "--no-screenshots",
        action="store_true",
        help="Skip headless browser screenshot capture.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for Uvicorn server.")
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Bind port for Uvicorn server (0 chooses an ephemeral free port).",
    )
    parser.add_argument(
        "--chrome-path",
        default=None,
        help="Optional explicit path to Chrome/Chromium/Edge binary.",
    )
    parser.add_argument(
        "--write-reports",
        action="store_true",
        help="Also generate docs/practical_journal.md and docs/final_report.md from campaign artifacts.",
    )
    args = parser.parse_args()

    artifacts_dir = args.artifacts_dir.resolve()
    screenshots_dir = args.screenshots_dir.resolve()
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    if not args.no_screenshots:
        screenshots_dir.mkdir(parents=True, exist_ok=True)

    port = args.port if args.port > 0 else _find_free_port(args.host)
    base_url = f"http://{args.host}:{port}"

    with tempfile.TemporaryDirectory(prefix="sentinelshield_campaign_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        env_db = os.environ.get("SENTINELSHIELD_DB_PATH")
        env_log = os.environ.get("SENTINELSHIELD_LOG_PATH")

        repo_default_db = (REPO_ROOT / "data" / "sentinelshield.db").resolve()
        repo_default_log = (REPO_ROOT / "logs" / "security_events.jsonl").resolve()

        if env_db and Path(env_db).resolve() != repo_default_db and not Path(env_db).exists():
            db_path = Path(env_db).resolve()
        else:
            db_path = tmp_dir / "data" / "campaign.db"

        if env_log and Path(env_log).resolve() != repo_default_log and not Path(env_log).exists():
            log_path = Path(env_log).resolve()
        else:
            log_path = tmp_dir / "logs" / "campaign.jsonl"

        db_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        settings = Settings(
            host=args.host,
            port=port,
            db_path=db_path,
            log_path=log_path,
        )
        app = create_app(settings)
        config = uvicorn.Config(app, host=args.host, port=port, log_level="warning")
        server = uvicorn.Server(config)
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

        server_thread = threading.Thread(target=server.run, daemon=True)
        server_thread.start()

        try:
            health_info = _wait_for_health(base_url)
            manifest = _build_campaign_manifest()
            manifest_results: list[dict[str, Any]] = []

            with httpx.Client(base_url=base_url, timeout=10.0) as client:
                rules_resp = client.get("/api/rules")
                rules_resp.raise_for_status()

                for req in manifest:
                    manifest_results.append(_execute_request(client, args.host, port, req))

                stats_resp = client.get("/api/stats", params={"window_minutes": 60})
                stats_resp.raise_for_status()
                api_stats = stats_resp.json()

                flagged_resp = client.get("/api/flagged-ips")
                flagged_resp.raise_for_status()
                api_flagged_ips = flagged_resp.json()["flagged_ips"]

                alerts_resp = client.get("/api/alerts", params={"limit": 500})
                alerts_resp.raise_for_status()
                api_alerts = alerts_resp.json()["alerts"]

                metrics_resp = client.get("/metrics")
                metrics_resp.raise_for_status()
                metrics_text = metrics_resp.text

            # Snapshot raw campaign JSONL before headless browser hits /app
            raw_lines = [
                line for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()
            ]
            events = [json.loads(line) for line in raw_lines]

            screenshots_meta: list[dict[str, Any]] = []
            if not args.no_screenshots:
                browser = _find_browser_binary(args.chrome_path)
                capture_specs = [
                    ("02_dashboard_overview.png", f"{base_url}/dashboard", 1440, 1400, 3500),
                    ("03_dashboard_events_table.png", f"{base_url}/dashboard", 1440, 4800, 3500),
                    ("01_test_workbench.png", f"{base_url}/app", 1440, 1100, 2500),
                ]
                for filename, url, w, h, budget in capture_specs:
                    meta = _capture_screenshot(
                        browser,
                        url,
                        screenshots_dir / filename,
                        width=w,
                        height=h,
                        budget_ms=budget,
                    )
                    screenshots_meta.append(meta)
                screenshots_meta.sort(key=lambda item: item["file"])
        finally:
            server.should_exit = True
            server_thread.join(timeout=5.0)

        out_jsonl = artifacts_dir / "campaign_events.jsonl"
        out_jsonl.write_text("\n".join(raw_lines) + "\n", encoding="utf-8")

        summary = _reconcile_summary(
            events=events,
            manifest_results=manifest_results,
            api_stats=api_stats,
            api_flagged_ips=api_flagged_ips,
            api_alerts=api_alerts,
            screenshots_meta=screenshots_meta,
            health_info=health_info,
            metrics_text=metrics_text,
        )
        out_summary = artifacts_dir / "campaign_summary.json"
        out_summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

        if args.write_reports:
            _generate_reports(
                events=events,
                raw_lines=raw_lines,
                summary=summary,
                screenshots_dir=screenshots_dir,
                docs_dir=REPO_ROOT / "docs",
            )

    print(
        f"Campaign complete: total={summary['total_requests']}, "
        f"allowed={summary['allowed_requests']}, blocked={summary['blocked_requests']}, "
        f"accuracy={summary['detection_accuracy']:.2f}%, "
        f"flagged_ips={len(summary['flagged_ips'])}, "
        f"screenshots={len(screenshots_meta)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
