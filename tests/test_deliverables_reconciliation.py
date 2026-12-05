from __future__ import annotations

import hashlib
import json
import math
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from PIL import Image
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from sentinelshield.config import Settings  # noqa: E402
from sentinelshield.main import create_app  # noqa: E402
from sentinelshield.models import SecurityEvent  # noqa: E402


def _snapshot_hashes(directory: Path) -> dict[str, str]:
    if not directory.exists():
        return {}
    return {
        str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(directory.rglob("*"))
        if p.is_file()
    }


def _validate_png(png_path: Path) -> None:
    assert png_path.exists(), f"Missing PNG: {png_path}"
    assert png_path.stat().st_size >= 5000, f"PNG too small: {png_path}"
    raw = png_path.read_bytes()
    assert raw.startswith(b"\x89PNG\r\n\x1a\n"), f"Invalid PNG magic: {png_path}"

    with Image.open(png_path) as img_v:
        img_v.verify()
    with Image.open(png_path) as img:
        img.load()
        width, height = img.size
        assert width >= 800 and height >= 450, f"Unexpected dimensions {width}x{height}"
        rgb = img.convert("RGB")
        step_x = max(1, width // 64)
        step_y = max(1, height // 64)
        sampled = [
            rgb.getpixel((x, y))
            for y in range(0, height, step_y)
            for x in range(0, width, step_x)
        ]

    assert len(set(sampled)) > 10, f"PNG appears blank: {png_path.name}"
    n = len(sampled)
    stddevs = []
    for ch in range(3):
        vals = [px[ch] for px in sampled]
        mean = sum(vals) / n
        stddevs.append(math.sqrt(sum((v - mean) ** 2 for v in vals) / n))
    assert max(stddevs) > 5.0, f"PNG lacks pixel variance: {png_path.name}"


def test_practical_guide_rules_routes_and_workflow(tmp_path: Path) -> None:
    guide_path = REPO_ROOT / "docs" / "practical_guide.md"
    assert guide_path.exists()
    text = guide_path.read_text(encoding="utf-8")
    low = text.lower()

    non_empty = [ln.strip() for ln in text.splitlines() if ln.strip()]
    assert non_empty and non_empty[0].startswith("# ")
    for bad in ("todo", "tbd", "fixme", "lorem ipsum", "[insert"):
        assert bad not in low

    for term in (
        "architecture",
        "rule",
        "log",
        "rate",
        "jsonl",
        "sqlite",
        "/dashboard",
        "/metrics",
        "grafana",
        "sql",
        "xss",
        "lfi",
        "traversal",
        "command",
        "url",
        "query",
        "header",
        "body",
    ):
        assert term in low, f"Missing term {term!r} in practical_guide.md"

    for field in (
        "timestamp",
        "source_ip",
        "detection_category",
        "decision",
        "classification",
        "matched_surface",
        "ip_status",
    ):
        assert field in text

    positions = []
    for n in range(1, 7):
        m = re.search(rf"\bStep\s+{n}\b", text, re.IGNORECASE)
        assert m is not None, f"Missing Step {n}"
        positions.append(m.start())
    assert positions == sorted(positions)

    # Verify all cited rule IDs and repo paths exist
    yaml_data = yaml.safe_load(
        (REPO_ROOT / "src" / "sentinelshield" / "rules" / "signatures.yaml").read_text(
            encoding="utf-8"
        )
    )
    valid_rule_ids = {r["rule_id"] for r in yaml_data["rules"]}
    for rid in valid_rule_ids:
        assert rid in text, f"Rule ID {rid} missing from practical_guide.md"

    cited_ids = set(re.findall(r"\b(?:SQL|XSS|LFI|TRAV|DIR|CMD)[-_]\d+\b", text))
    assert cited_ids.issubset(valid_rule_ids), f"Invalid rule IDs: {cited_ids - valid_rule_ids}"

    repo_refs = re.findall(
        r"`((?:src|scripts|grafana|prometheus)/[a-zA-Z0-9_./-]+\.(?:py|yaml|yml|json|md))`",
        text,
    )
    for rel in repo_refs:
        assert (REPO_ROOT / rel).exists(), f"Missing cited repo path: {rel}"

    # Verify sample GET query URLs resolve on live app without 404/500
    settings = Settings(
        db_path=tmp_path / "guide.db",
        log_path=tmp_path / "guide.jsonl",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        for idx, url in enumerate(
            re.findall(r"(/app(?:/[a-zA-Z0-9_./-]+)?\?[^\s`\"')]+)", text)
        ):
            r = client.get(url, headers={"X-Forwarded-For": f"198.51.101.{idx + 1}"})
            assert r.status_code in (200, 403, 429), f"{url} -> {r.status_code}"


def test_run_campaign_cli_isolated_execution(tmp_path: Path) -> None:
    script = REPO_ROOT / "scripts" / "run_campaign.py"
    assert script.exists()

    hlp = subprocess.run(
        [sys.executable, str(script), "--help"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert hlp.returncode == 0
    assert "--artifacts-dir" in hlp.stdout
    assert "--screenshots-dir" in hlp.stdout
    assert "--no-screenshots" in hlp.stdout

    before_docs = _snapshot_hashes(REPO_ROOT / "docs")

    art_dir = tmp_path / "artifacts"
    scr_dir = tmp_path / "screenshots"
    env = os.environ.copy()
    env["SENTINELSHIELD_DB_PATH"] = str(tmp_path / "data" / "isolated.db")
    env["SENTINELSHIELD_LOG_PATH"] = str(tmp_path / "logs" / "isolated.jsonl")

    res = subprocess.run(
        [
            sys.executable,
            str(script),
            "--artifacts-dir",
            str(art_dir),
            "--screenshots-dir",
            str(scr_dir),
            "--no-screenshots",
        ],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert res.returncode == 0, f"STDOUT={res.stdout}\nSTDERR={res.stderr}"

    assert _snapshot_hashes(REPO_ROOT / "docs") == before_docs, "Isolated run mutated docs/"

    jsonl_path = art_dir / "campaign_events.jsonl"
    summary_path = art_dir / "campaign_summary.json"
    assert jsonl_path.exists() and jsonl_path.stat().st_size > 0
    assert summary_path.exists() and summary_path.stat().st_size > 0

    events = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["total_requests"] == len(events)
    assert summary["true_positives"] + summary["true_negatives"] + summary["false_positives"] + summary["false_negatives"] == len(events)


def test_committed_artifacts_screenshots_and_reports_reconcile() -> None:
    artifacts_dir = REPO_ROOT / "docs" / "artifacts"
    screenshots_dir = REPO_ROOT / "docs" / "screenshots"

    for folder in (artifacts_dir, screenshots_dir):
        assert folder.exists()
        files = [p for p in folder.iterdir() if p.is_file()]
        assert files
        for p in files:
            assert p.stat().st_size > 0
            assert not p.name.endswith((".tmp", ".lock", ".part"))

    jsonl_path = artifacts_dir / "campaign_events.jsonl"
    summary_path = artifacts_dir / "campaign_summary.json"
    assert jsonl_path.exists() and summary_path.exists()

    raw_lines = [ln for ln in jsonl_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    events: list[dict[str, Any]] = []
    parsed_times: list[datetime] = []
    for line in raw_lines:
        ev = json.loads(line)
        SecurityEvent.model_validate(ev)
        assert ev["timestamp"].endswith("Z")
        dt = datetime.fromisoformat(ev["timestamp"][:-1] + "+00:00").astimezone(timezone.utc)
        parsed_times.append(dt)
        events.append(ev)

    assert parsed_times == sorted(parsed_times), "JSONL timestamps not monotonic"

    cats = {e["detection_category"] for e in events}
    assert {
        "NONE",
        "SQL_INJECTION",
        "XSS",
        "LFI",
        "DIRECTORY_TRAVERSAL",
        "COMMAND_INJECTION",
        "BRUTE_FORCE",
        "AUTOMATED_SCANNING",
        "RATE_LIMIT",
    }.issubset(cats)

    surfaces = {e["matched_surface"] for e in events}
    assert {"url", "query", "headers", "body", "rate_limiter", "none"}.issubset(surfaces)

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    total = len(events)
    allowed = sum(1 for e in events if e["decision"] == "allow")
    blocked = sum(1 for e in events if e["decision"] == "block")
    assert summary["total_requests"] == total
    assert summary["allowed_requests"] == allowed
    assert summary["blocked_requests"] == blocked
    assert (
        summary["true_positives"]
        + summary["true_negatives"]
        + summary["false_positives"]
        + summary["false_negatives"]
        == total
    )
    expected_acc = round(
        (summary["true_positives"] + summary["true_negatives"]) / total * 100.0, 2
    )
    assert abs(summary["detection_accuracy"] - expected_acc) <= 0.01

    for cat, count in summary["category_counts"].items():
        actual = sum(1 for e in events if e["detection_category"] == cat)
        assert count == actual

    jsonl_flagged = {e["source_ip"] for e in events if e["ip_status"] != "clean"}
    summary_flagged = {item["source_ip"] for item in summary["flagged_ips"]}
    assert summary_flagged == jsonl_flagged and len(summary_flagged) >= 1

    # Screenshots validation
    pngs = sorted(screenshots_dir.glob("*.png"))
    assert len(pngs) >= 2
    for png in pngs:
        _validate_png(png)

    # Journal & Final Report reconciliation
    journal_path = REPO_ROOT / "docs" / "practical_journal.md"
    report_path = REPO_ROOT / "docs" / "final_report.md"
    journal = journal_path.read_text(encoding="utf-8")
    report = report_path.read_text(encoding="utf-8")

    for bad in ("todo", "tbd", "fixme", "[screenshot", "placeholder", "xx%"):
        assert bad not in journal.lower()
        assert bad not in report.lower()

    imgs = re.findall(r"!\[([^\]]*)\]\(([^)]+)\)", journal)
    assert len(imgs) >= 2
    for alt, rel in imgs:
        assert alt.strip()
        resolved = (journal_path.parent / rel).resolve()
        assert resolved.exists()
        _validate_png(resolved)

    raw_line_set = set(raw_lines)
    quoted_json_lines = [
        ln.strip()
        for ln in journal.splitlines()
        if ln.strip().startswith("{") and ln.strip().endswith("}") and "event_id" in ln
    ]
    assert len(quoted_json_lines) >= 5
    for qline in quoted_json_lines:
        assert qline in raw_line_set, f"Journal line not verbatim in JSONL: {qline[:80]}"

    assert str(total) in journal and str(total) in report
    assert str(blocked) in report
    for ip in summary_flagged:
        assert ip in journal and ip in report
    for cat, cnt in summary["category_counts"].items():
        assert cat in report and str(cnt) in report

    pcts = [float(m) for m in re.findall(r"(\d+(?:\.\d+)?)\s*%", report)]
    assert pcts and all(0.0 <= p <= 100.0 for p in pcts)
    assert any(abs(p - summary["detection_accuracy"]) <= 0.15 for p in pcts)
