"""Shared opaque-box E2E test harness, fixtures, and artifact validators for SentinelShield."""

from __future__ import annotations

import hashlib
import http.client
import itertools
import json
import math
import re
import socket
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Generator, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
import yaml
from fastapi.testclient import TestClient
from PIL import Image
from prometheus_client.parser import text_string_to_metric_families

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def import_sut_attr(module_name: str, attr_name: str) -> Any:
    """Lazily import a public SentinelShield symbol; fail clearly if unavailable."""
    try:
        mod = __import__(module_name, fromlist=[attr_name])
        return getattr(mod, attr_name)
    except (ImportError, AttributeError) as exc:
        pytest.fail(
            f"SentinelShield public contract unavailable ({module_name}.{attr_name}): {exc}",
            pytrace=False,
        )


_IP_COUNTER = itertools.count(1)


def _next_test_ip() -> str:
    idx = next(_IP_COUNTER)
    octet3 = (idx // 250) % 250 + 1
    octet4 = (idx % 250) + 1
    return f"10.200.{octet3}.{octet4}"


@pytest.fixture
def ip_factory() -> Callable[[], str]:
    """Mint distinct, non-loopback IPv4 addresses for single- or multi-IP tests."""
    return _next_test_ip


@pytest.fixture
def client_ip(ip_factory: Callable[[], str]) -> str:
    """Unique source IP assigned to the current test."""
    return ip_factory()


@pytest.fixture
def make_settings(tmp_path: Path) -> Callable[..., Any]:
    """Factory creating isolated Settings per test with unique SQLite & JSONL paths."""
    created_counter = itertools.count(0)

    def _factory(**overrides: Any) -> Any:
        settings_cls = import_sut_attr("sentinelshield.config", "Settings")
        idx = next(created_counter)
        suffix = f"_{idx}" if idx else ""
        defaults: dict[str, Any] = {
            "db_path": tmp_path / f"data{suffix}" / "sentinelshield.db",
            "log_path": tmp_path / f"logs{suffix}" / "security_events.jsonl",
            "trust_proxy_headers": True,
        }
        defaults.update(overrides)
        return settings_cls(**defaults)

    return _factory


@pytest.fixture
def default_settings(make_settings: Callable[..., Any]) -> Any:
    return make_settings()


@pytest.fixture
def make_app(make_settings: Callable[..., Any]) -> Callable[..., tuple[Any, Any]]:
    """Factory returning (FastAPI app, Settings) from create_app(settings)."""

    def _factory(**setting_overrides: Any) -> tuple[Any, Any]:
        create_app = import_sut_attr("sentinelshield.main", "create_app")
        settings = make_settings(**setting_overrides)
        app = create_app(settings)
        return app, settings

    return _factory


@dataclass
class E2EClientBundle:
    client: TestClient
    app: Any
    settings: Any
    client_ip: str

    def xff_headers(self, ip: str | None = None, **extra: str) -> dict[str, str]:
        headers = {"X-Forwarded-For": ip if ip is not None else self.client_ip}
        headers.update(extra)
        return headers

    def test_ip_headers(self, ip: str | None = None, **extra: str) -> dict[str, str]:
        headers = {"X-Test-Client-IP": ip if ip is not None else self.client_ip}
        headers.update(extra)
        return headers


@pytest.fixture
def make_client(
    make_app: Callable[..., tuple[Any, Any]],
    client_ip: str,
) -> Generator[Callable[..., E2EClientBundle], None, None]:
    opened: list[TestClient] = []

    def _factory(**setting_overrides: Any) -> E2EClientBundle:
        app, settings = make_app(**setting_overrides)
        tc = TestClient(app)
        tc.__enter__()
        opened.append(tc)
        return E2EClientBundle(client=tc, app=app, settings=settings, client_ip=client_ip)

    yield _factory

    for tc in reversed(opened):
        tc.__exit__(None, None, None)


@pytest.fixture
def e2e_client(make_client: Callable[..., E2EClientBundle]) -> E2EClientBundle:
    """Default isolated TestClient with trust_proxy_headers=True and tmp_path storage."""
    return make_client()


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass
class LiveServerHandle:
    base_url: str
    host: str
    port: int
    app: Any
    settings: Any
    client_ip: str

    def raw_request(
        self,
        method: str,
        target: str,
        headers: dict[str, str] | None = None,
        body: bytes | str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        """Send an un-normalized HTTP/1.1 request (preserves raw `..` / `%2f` paths)."""
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5.0)
        try:
            conn.request(method, target, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw_body = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw_body
        finally:
            conn.close()


@pytest.fixture
def make_e2e_server(
    make_app: Callable[..., tuple[Any, Any]],
    client_ip: str,
) -> Generator[Callable[..., LiveServerHandle], None, None]:
    servers: list[tuple[uvicorn.Server, threading.Thread]] = []

    def _start(**setting_overrides: Any) -> LiveServerHandle:
        port = _find_free_port()
        app, settings = make_app(host="127.0.0.1", port=port, **setting_overrides)
        config = uvicorn.Config(
            app, host="127.0.0.1", port=port, log_level="warning", proxy_headers=False
        )
        server = uvicorn.Server(config)
        # Prevent uvicorn from installing OS signal handlers on a background thread.
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        base_url = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 5.0
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            if not thread.is_alive():
                pytest.fail("Live Uvicorn server thread exited prematurely during startup")
            try:
                resp = httpx.get(f"{base_url}/health", timeout=0.5)
                if resp.status_code == 200:
                    servers.append((server, thread))
                    return LiveServerHandle(
                        base_url=base_url,
                        host="127.0.0.1",
                        port=port,
                        app=app,
                        settings=settings,
                        client_ip=client_ip,
                    )
            except Exception as exc:
                last_err = exc
            time.sleep(0.05)

        server.should_exit = True
        thread.join(timeout=2.0)
        pytest.fail(f"Live Uvicorn server failed readiness check at {base_url}/health: {last_err}")

    yield _start

    for server, thread in reversed(servers):
        server.should_exit = True
        thread.join(timeout=5.0)


@pytest.fixture
def e2e_server(make_e2e_server: Callable[..., LiveServerHandle]) -> LiveServerHandle:
    return make_e2e_server()


def load_yaml_rules_list(rules_path: Path) -> list[dict[str, Any]]:
    """Load rules from a YAML signature file regardless of top-level list vs dict wrapper."""
    raw = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return [dict(item) for item in raw]
    if isinstance(raw, dict):
        for val in raw.values():
            if isinstance(val, list):
                return [dict(item) for item in val]
    raise AssertionError(f"Unexpected YAML rules structure in {rules_path}: {type(raw)}")


def write_rules_yaml(
    target_path: Path,
    rules: list[dict[str, Any]],
    template_rules_path: Path | None = None,
) -> Path:
    """Write a signature YAML matching the SUT's expected top-level structure."""
    payload: Any = {"rules": rules}
    if template_rules_path is not None and template_rules_path.exists():
        loaded = yaml.safe_load(template_rules_path.read_text(encoding="utf-8"))
        if isinstance(loaded, list):
            payload = rules
        elif isinstance(loaded, dict):
            key = next((k for k, v in loaded.items() if isinstance(v, list)), "rules")
            payload = {key: rules}
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return target_path


@pytest.fixture
def make_suspicious_rules_file(tmp_path: Path, default_settings: Any) -> Callable[..., tuple[Path, str]]:
    """Create a deterministic YAML rules file containing a `severity: suspicious` rule."""
    counter = itertools.count(1)

    def _create(
        include_default_rules: bool = True,
        token: str = "E2E_SUSPICIOUS_PROBE",
        category: str = "SQL_INJECTION",
    ) -> tuple[Path, str]:
        idx = next(counter)
        rules: list[dict[str, Any]] = []
        if include_default_rules and Path(default_settings.rules_path).exists():
            rules.extend(load_yaml_rules_list(Path(default_settings.rules_path)))
        rules.append(
            {
                "rule_id": f"E2E-SUSP-{idx}",
                "name": f"E2E Deterministic Suspicious Rule {idx}",
                "category": category,
                "severity": "suspicious",
                "targets": ["url", "query", "headers", "body"],
                "pattern": re.escape(token),
                "default_action": "allow",
                "description": "Deterministic suspicious-severity rule for E2E verification.",
            }
        )
        out_path = tmp_path / f"suspicious_rules_{idx}.yaml"
        write_rules_yaml(out_path, rules, template_rules_path=Path(default_settings.rules_path))
        return out_path, token

    return _create


def read_jsonl_events(log_path: Path) -> list[dict[str, Any]]:
    """Read and parse all non-empty JSONL lines from log_path."""
    if not log_path.exists():
        return []
    events: list[dict[str, Any]] = []
    text = log_path.read_text(encoding="utf-8")
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        parsed = json.loads(stripped)
        assert isinstance(parsed, dict), f"JSONL line {idx} is not a JSON object: {parsed!r}"
        events.append(parsed)
    return events


def _normalize_sqlite_row(row: sqlite3.Row) -> dict[str, Any]:
    out = dict(row)
    for key in ("matched_categories", "matched_rules", "reasons"):
        val = out.get(key)
        if isinstance(val, str):
            stripped = val.strip()
            if stripped.startswith("["):
                try:
                    out[key] = json.loads(stripped)
                except json.JSONDecodeError:
                    pass
    return out


def query_sqlite_events(db_path: Path) -> list[dict[str, Any]]:
    """Query all rows from documented SQLite `security_events` table."""
    assert db_path.exists(), f"SQLite database does not exist: {db_path}"
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT * FROM security_events ORDER BY rowid ASC").fetchall()
        return [_normalize_sqlite_row(row) for row in rows]
    finally:
        conn.close()


def query_sqlite_flagged_ips(db_path: Path, log_path: Path | None = None) -> list[dict[str, Any]]:
    """Inspect flagged IP rows via `flagged_ips` SQLite table if present, or SecurityRepository."""
    assert db_path.exists(), f"SQLite database does not exist: {db_path}"
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "flagged_ips" in tables:
            rows = conn.execute("SELECT * FROM flagged_ips").fetchall()
            return [_normalize_sqlite_row(row) for row in rows]
    finally:
        conn.close()

    repo_cls = import_sut_attr("sentinelshield.storage", "SecurityRepository")
    repo = repo_cls(db_path, log_path or (db_path.parent / "security_events.jsonl"))
    return [dict(item) for item in repo.list_flagged_ips()]


def parse_prometheus_samples(metrics_text: str) -> dict[str, list[tuple[dict[str, str], float]]]:
    """Parse Prometheus exposition text and index strictly by Sample.name (preserves _total)."""
    samples: dict[str, list[tuple[dict[str, str], float]]] = {}
    for family in text_string_to_metric_families(metrics_text):
        for sample in family.samples:
            samples.setdefault(sample.name, []).append((dict(sample.labels), float(sample.value)))
    return samples


def sum_metric(
    samples: dict[str, list[tuple[dict[str, str], float]]],
    metric_name: str,
    **label_filter: str,
) -> float:
    """Sum sample values for metric_name matching optional label_filter."""
    total = 0.0
    for labels, value in samples.get(metric_name, []):
        if all(labels.get(k) == v for k, v in label_filter.items()):
            total += value
    return total


def extract_promql_metrics_and_labels(expr: str) -> tuple[set[str], set[str]]:
    """Extract sentinelshield_* metric names and referenced label keys from a PromQL expression."""
    metrics = set(re.findall(r"\bsentinelshield_[a-zA-Z0-9_]+\b", expr))
    labels: set[str] = set()
    for selector_body in re.findall(r"\{([^}]*)\}", expr):
        for key in re.findall(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|!=|=~|!~)", selector_body):
            labels.add(key)
    for grouping_body in re.findall(r"\b(?:by|without)\s*\(([^)]*)\)", expr):
        for key in re.findall(r"[a-zA-Z_][a-zA-Z0-9_]*", grouping_body):
            labels.add(key)
    return metrics, labels


def iter_grafana_panels(dashboard_obj: dict[str, Any]) -> Iterable[dict[str, Any]]:
    """Recursively yield all panels in a Grafana dashboard JSON (including collapsed rows)."""
    def _walk(panel_list: list[dict[str, Any]]) -> Iterable[dict[str, Any]]:
        for panel in panel_list:
            if not isinstance(panel, dict):
                continue
            yield panel
            nested = panel.get("panels")
            if isinstance(nested, list):
                yield from _walk(nested)

    panels = dashboard_obj.get("panels") or []
    if isinstance(panels, list):
        yield from _walk(panels)


def parse_utc_iso8601(ts: str) -> datetime:
    """Validate and parse a UTC ISO-8601 timestamp string."""
    assert isinstance(ts, str) and ts.strip(), f"Empty or non-string timestamp: {ts!r}"
    assert ts.endswith("Z") or ts.endswith("+00:00"), f"Timestamp not explicitly UTC: {ts!r}"
    normalized = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    dt = datetime.fromisoformat(normalized)
    assert dt.tzinfo is not None, f"Timestamp missing timezone info: {ts!r}"
    return dt.astimezone(timezone.utc)


def validate_png_screenshot(
    png_path: Path,
    min_bytes: int = 5000,
    min_width: int = 800,
    min_height: int = 450,
) -> dict[str, Any]:
    """Validate PNG magic header, Pillow decode, dimensions, and non-blank pixel entropy."""
    assert png_path.exists(), f"Missing PNG screenshot: {png_path}"
    size_bytes = png_path.stat().st_size
    assert size_bytes >= min_bytes, f"PNG {png_path.name} too small ({size_bytes} bytes < {min_bytes})"
    raw = png_path.read_bytes()
    assert raw.startswith(b"\x89PNG\r\n\x1a\n"), f"Invalid PNG magic header in {png_path.name}"

    with Image.open(png_path) as img_verify:
        img_verify.verify()

    with Image.open(png_path) as img:
        img.load()
        width, height = img.size
        assert width >= min_width, f"PNG {png_path.name} width {width} < {min_width}"
        assert height >= min_height, f"PNG {png_path.name} height {height} < {min_height}"
        rgb = img.convert("RGB")
        # Sample grid up to ~4000 pixels for fast, reliable variance & color diversity checks
        step_x = max(1, width // 64)
        step_y = max(1, height // 64)
        sampled = [
            rgb.getpixel((x, y))
            for y in range(0, height, step_y)
            for x in range(0, width, step_x)
        ]

    unique_colors = len(set(sampled))
    assert unique_colors > 10, f"PNG {png_path.name} appears blank/flat (unique sampled colors={unique_colors})"

    n = len(sampled)
    stddevs: list[float] = []
    for channel in range(3):
        vals = [px[channel] for px in sampled]
        mean = sum(vals) / n
        var = sum((v - mean) ** 2 for v in vals) / n
        stddevs.append(math.sqrt(var))
    max_stddev = max(stddevs)
    assert max_stddev > 5.0, f"PNG {png_path.name} has near-zero pixel variance (max channel stddev={max_stddev:.2f})"

    return {
        "path": str(png_path),
        "size_bytes": size_bytes,
        "width": width,
        "height": height,
        "unique_sampled_colors": unique_colors,
        "max_channel_stddev": max_stddev,
    }


def discover_campaign_artifacts(repo_root: Path = REPO_ROOT) -> tuple[list[Path], list[Path]]:
    """Dynamically discover committed JSONL and summary JSON artifacts under docs/artifacts/."""
    artifacts_dir = repo_root / "docs" / "artifacts"
    jsonl_files = sorted(artifacts_dir.glob("*.jsonl")) if artifacts_dir.exists() else []
    json_files = sorted(artifacts_dir.glob("*.json")) if artifacts_dir.exists() else []
    return jsonl_files, json_files


def discover_screenshots(repo_root: Path = REPO_ROOT) -> list[Path]:
    """Dynamically discover committed PNG screenshots under docs/screenshots/."""
    screenshots_dir = repo_root / "docs" / "screenshots"
    return sorted(screenshots_dir.glob("*.png")) if screenshots_dir.exists() else []


def load_primary_summary_json(json_files: list[Path]) -> dict[str, Any]:
    """Load the primary summary JSON artifact from docs/artifacts/."""
    assert json_files, "Expected at least one summary .json file in docs/artifacts/"
    for candidate in json_files:
        data = json.loads(candidate.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    raise AssertionError(f"No JSON object summary found in {[p.name for p in json_files]}")


def extract_summary_int(summary: dict[str, Any], *candidate_keys: str) -> int:
    """Extract an integer count from summary JSON checking nested stats dict if needed."""
    containers = [summary]
    for nested_key in ("summary", "stats", "metrics", "totals", "confusion_matrix"):
        nested = summary.get(nested_key)
        if isinstance(nested, dict):
            containers.append(nested)
    for container in containers:
        for key in candidate_keys:
            if key in container and container[key] is not None:
                return int(container[key])
    raise KeyError(f"None of {candidate_keys} found in summary JSON keys: {list(summary.keys())}")


def extract_summary_float(summary: dict[str, Any], *candidate_keys: str) -> float:
    """Extract a float metric from summary JSON checking nested dicts if needed."""
    containers = [summary]
    for nested_key in ("summary", "stats", "metrics", "totals", "evaluation"):
        nested = summary.get(nested_key)
        if isinstance(nested, dict):
            containers.append(nested)
    for container in containers:
        for key in candidate_keys:
            if key in container and container[key] is not None:
                return float(container[key])
    raise KeyError(f"None of {candidate_keys} found in summary JSON keys: {list(summary.keys())}")


def extract_summary_categories(summary: dict[str, Any]) -> dict[str, int]:
    """Extract category distribution mapping from summary JSON."""
    for key in ("category_counts", "categories", "attack_category_distribution", "category_breakdown"):
        val = summary.get(key)
        if isinstance(val, dict):
            return {str(k): int(v) for k, v in val.items()}
    for nested_key in ("summary", "stats"):
        nested = summary.get(nested_key)
        if isinstance(nested, dict):
            for key in ("category_counts", "categories", "attack_category_distribution"):
                val = nested.get(key)
                if isinstance(val, dict):
                    return {str(k): int(v) for k, v in val.items()}
    raise KeyError(f"No category breakdown dict found in summary JSON keys: {list(summary.keys())}")


def extract_summary_flagged_ips(summary: dict[str, Any]) -> list[str]:
    """Extract list of flagged IP strings from summary JSON."""
    for key in ("flagged_ips", "flagged_ip_details", "repeatedly_flagged_ips"):
        val = summary.get(key)
        if isinstance(val, list):
            ips: list[str] = []
            for item in val:
                if isinstance(item, str):
                    ips.append(item)
                elif isinstance(item, dict) and "source_ip" in item:
                    ips.append(str(item["source_ip"]))
                elif isinstance(item, dict) and "ip" in item:
                    ips.append(str(item["ip"]))
            return ips
    raise KeyError(f"No flagged_ips list found in summary JSON keys: {list(summary.keys())}")


def snapshot_directory_hashes(directory: Path) -> dict[str, str]:
    """Compute SHA-256 hashes of all files in directory for non-destructive test checks."""
    if not directory.exists():
        return {}
    result: dict[str, str] = {}
    for p in sorted(directory.rglob("*")):
        if p.is_file():
            result[str(p.relative_to(directory))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return result
