# SentinelShield

SentinelShield is a self-contained educational Intrusion Detection and Web Protection System (lightweight Web Application Firewall) built with FastAPI, Uvicorn, SQLite, JSONL structured logging, Prometheus metrics, Grafana provisioning, and an offline-safe dynamic web dashboard.

## Architecture Overview

Requests targeting protected prefixes (default `/app` and `/app/*`) pass through the `SentinelShieldMiddleware` ASGI pipeline:

1. **Client IP Resolution (`resolve_client_ip`)**: Resolves the client address from the socket peer or validated `X-Test-Client-IP` / `X-Forwarded-For` headers when `trust_proxy_headers=True`.
2. **Traffic Behavior & Rate-Limiting (`RateLimiter`)**: Enforces sliding-window request volume limits (`RATE_LIMIT`), repeated identical request detection (`BRUTE_FORCE`), multi-path probing detection (`AUTOMATED_SCANNING`), and temporary-to-permanent IP flagging (`429 Too Many Requests`).
3. **Signature Inspection (`InspectionEngine`)**: Normalizes and inspects URL path, query parameters, HTTP headers, and request bodies (`JSON`, `application/x-www-form-urlencoded`, raw text) against YAML signatures covering `SQL_INJECTION`, `XSS`, `LFI`, `DIRECTORY_TRAVERSAL`, and `COMMAND_INJECTION` (`403 Forbidden` on block).
4. **Telemetry & Persistence (`SecurityRepository` & `MetricsRegistry`)**: Atomically persists every inspected request to SQLite (`data/sentinelshield.db`) and appends one JSON line to `logs/security_events.jsonl`, generates structured `AlertEvent` records, and updates Prometheus counters, gauges, and histograms.

Management and observability routes (`/`, `/dashboard`, `/api/*`, `/metrics`, `/health`, `/static/*`) bypass WAF blocking so operators retain visibility during active attack campaigns.

## Installation

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt
pip install -e .
```

## Running Locally

Start SentinelShield using the module CLI entrypoint or Uvicorn directly:

```bash
python -m sentinelshield --host 127.0.0.1 --port 8000
```

Or with Uvicorn:

```bash
uvicorn sentinelshield.main:app --host 127.0.0.1 --port 8000
```

Then open:

- Test Workbench: `http://127.0.0.1:8000/app`
- Live Security Dashboard: `http://127.0.0.1:8000/dashboard`
- Prometheus Metrics: `http://127.0.0.1:8000/metrics`
- Health Check: `http://127.0.0.1:8000/health`

## Running with Docker Compose (SentinelShield + Prometheus + Grafana)

```bash
docker compose up --build
```

- SentinelShield Web & WAF: `http://127.0.0.1:8000`
- Prometheus: `http://127.0.0.1:9090`
- Grafana (pre-provisioned `SentinelShield WAF & IDS Telemetry` dashboard): `http://127.0.0.1:3000`

## Endpoints Reference

| Endpoint | Methods | WAF Protected | Purpose |
|---|---|---|---|
| `/` | `GET` | No | Landing view / workbench overview |
| `/app` | `GET` | Yes (under `/app`) | Interactive HTML test workbench |
| `/app/search` | `GET` | Yes | Simulated search (`?q=...`) |
| `/app/file` | `GET` | Yes | Simulated virtual file lookup (`?name=...`) |
| `/app/files/{filepath}` | `GET` | Yes | Simulated virtual file path lookup |
| `/app/tools/ping` | `GET`, `POST` | Yes | Simulated ping utility (`host`) |
| `/app/login` | `POST` | Yes | Simulated login (`username`, `password`) |
| `/app/comment` | `POST` | Yes | Simulated comment submission (`author`, `comment`) |
| `/app/echo` | `GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`, `HEAD` | Yes | Echoes method, query, and body safely |
| `/dashboard` | `GET` | No | Dynamic auto-refreshing security dashboard |
| `/api/stats` | `GET` | No | Windowed KPIs, categories, surfaces, trends |
| `/api/events` | `GET` | No | Recent security events (`limit`, `decision`, `category`) |
| `/api/alerts` | `GET` | No | Recent alerts (`limit`) |
| `/api/flagged-ips` | `GET` | No | Active flagged IPs (`include_clean`) |
| `/api/rules` | `GET` | No | Loaded signature rules |
| `/metrics` | `GET` | No | Prometheus exposition endpoint |
| `/health` | `GET` | No | Service health & loaded rule count |

## Configuration Environment Variables (`SENTINELSHIELD_*`)

- `SENTINELSHIELD_HOST` (default `127.0.0.1`)
- `SENTINELSHIELD_PORT` (default `8000`)
- `SENTINELSHIELD_DB_PATH` (default `data/sentinelshield.db`)
- `SENTINELSHIELD_LOG_PATH` (default `logs/security_events.jsonl`)
- `SENTINELSHIELD_RULES_PATH` (default `src/sentinelshield/rules/signatures.yaml`)
- `SENTINELSHIELD_RATE_LIMIT_WINDOW_SECONDS` (default `60`)
- `SENTINELSHIELD_RATE_LIMIT_MAX_REQUESTS` (default `20`)
- `SENTINELSHIELD_BRUTE_FORCE_THRESHOLD` (default `5`)
- `SENTINELSHIELD_SCAN_THRESHOLD` (default `8`)
- `SENTINELSHIELD_TEMP_BAN_SECONDS` (default `120`)
- `SENTINELSHIELD_PERM_BAN_VIOLATION_THRESHOLD` (default `3`)
- `SENTINELSHIELD_TRUST_PROXY_HEADERS` (default `true`)
- `SENTINELSHIELD_SUSPICIOUS_ACTION` (`allow` or `block`, default `allow`)
- `SENTINELSHIELD_PROTECTED_PREFIXES` (default `("/app",)`)

## Running Tests

```bash
python -m pytest tests/test_rules_and_rate_limiter.py tests/test_storage_metrics_grafana.py tests/test_app_and_dashboard.py -v
```
