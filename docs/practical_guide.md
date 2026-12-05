# SentinelShield Practical Lab Guide

SentinelShield is a self-contained educational Intrusion Detection and Web Protection System (lightweight Web Application Firewall) built with FastAPI, Uvicorn, SQLite, JSONL structured logging, Prometheus metrics, Grafana provisioning, and an offline-safe dynamic web dashboard.

---

## 1. System Architecture & Request Pipeline

Every HTTP request targeting a protected prefix (default `/app` and `/app/*`) passes through the `SentinelShieldMiddleware` ASGI pipeline (`src/sentinelshield/middleware.py`), while management and observability endpoints (`/`, `/health`, `/metrics`, `/dashboard`, `/api/stats`, `/api/events`, `/api/alerts`, `/api/flagged-ips`, `/api/rules`, `/static/*`) bypass WAF blocking so operators retain visibility during active attack campaigns.

```text
HTTP Request (/app/*)
   │
   ▼
[1] Client IP Resolution (resolve_client_ip in src/sentinelshield/rate_limiter.py)
   │  Extracts socket remote_addr or validated X-Test-Client-IP / X-Forwarded-For
   ▼
[2] Traffic Behavior & Rate Limiter (RateLimiter in src/sentinelshield/rate_limiter.py)
   │  Checks active flags (temporary_flagged / permanent_flagged),
   │  sliding-window rate limit, repeated identical requests (BRUTE_FORCE),
   │  and multi-path probing (AUTOMATED_SCANNING).
   ├──► Breach / Flagged -> HTTP 429 JSON + SecurityEvent + AlertEvent
   │
   ▼
[3] HTTP Normalization & Signature Engine (InspectionEngine in src/sentinelshield/rules/engine.py)
   │  Inspects URL, query parameters, HTTP headers, and request body
   │  against src/sentinelshield/rules/signatures.yaml.
   ├──► Malicious match -> HTTP 403 JSON + violation increment + SecurityEvent + AlertEvent
   │
   ▼
[4] Protected Target Application (src/sentinelshield/test_app.py)
   │  Executes simulated /app/* endpoint (search, file, tools/ping, login, comment, echo)
   ▼
[5] Telemetry, Storage & Dashboards
      ├── SQLite & JSONL (SecurityRepository in src/sentinelshield/storage.py)
      │     -> data/sentinelshield.db + logs/security_events.jsonl
      ├── Prometheus Exporter (MetricsRegistry in src/sentinelshield/metrics.py)
      │     -> /metrics scraped by prometheus/prometheus.yml
      ├── Dynamic Web Dashboard -> /dashboard + /api/* (src/sentinelshield/dashboard_api.py)
      └── Grafana Dashboard -> grafana/dashboards/sentinelshield_waf.json
```

### Key Components & Repository Files

- `src/sentinelshield/config.py`: `Settings` model loading `SENTINELSHIELD_*` environment variables and default thresholds.
- `src/sentinelshield/models.py`: Canonical Pydantic models (`RuleDefinition`, `InspectionResult`, `RateLimitDecision`, `SecurityEvent`, `AlertEvent`, `FlaggedIPState`).
- `src/sentinelshield/rules/signatures.yaml`: 23 declarative attack signatures across 5 categories.
- `src/sentinelshield/rules/engine.py`: `InspectionEngine` performing multi-pass normalization and deterministic rule evaluation.
- `src/sentinelshield/rate_limiter.py`: `resolve_client_ip` and `RateLimiter` state machine for sliding-window rate limits, brute-force, scanning, and IP flagging.
- `src/sentinelshield/middleware.py`: `SentinelShieldMiddleware` preserving raw un-normalized URL paths (`raw_path`) and enforcing `403` / `429` blocks.
- `src/sentinelshield/storage.py`: `SecurityRepository` writing atomic SQLite records and line-delimited JSONL (`logs/security_events.jsonl`) entries.
- `src/sentinelshield/metrics.py`: `MetricsRegistry` exposing 7 `sentinelshield_*` Prometheus metrics at `/metrics`.
- `src/sentinelshield/test_app.py`: Local educational test endpoints under `/app`.
- `src/sentinelshield/dashboard_api.py`: `/health`, `/metrics`, `/dashboard`, `/api/stats`, `/api/events`, `/api/alerts`, `/api/flagged-ips`, `/api/rules`.
- `src/sentinelshield/main.py`: FastAPI application factory `create_app()`.
- `prometheus/prometheus.yml`: Prometheus scrape job targeting SentinelShield `/metrics`.
- `grafana/provisioning/datasources/prometheus.yml` & `grafana/provisioning/dashboards/dashboards.yml`: Grafana auto-provisioning configs.
- `grafana/dashboards/sentinelshield_waf.json`: Pre-built Grafana WAF & IDS dashboard.
- `scripts/run_campaign.py`: Automated 6-step campaign runner, Chrome screenshot capturer, and summary exporter.

---

## 2. Predefined Rule Definitions & Behavioral Thresholds

### 2.1 Signature Rule Catalog (`src/sentinelshield/rules/signatures.yaml`)

SentinelShield loads 23 signature rules across 5 categories (`SQL_INJECTION`, `XSS`, `LFI`, `DIRECTORY_TRAVERSAL`, `COMMAND_INJECTION`). Every rule inspects all 4 HTTP surfaces (`url`, `query`, `headers`, `body`). By default, `malicious` rules enforce `block` (`403`) while `suspicious` rules enforce `allow` (controlled by `SENTINELSHIELD_SUSPICIOUS_ACTION`, default `allow`) and still emit a `low` severity alert.

| Rule ID | Name | Category | Severity | Default Action | Summary of Detection Logic |
|---|---|---|---|---|---|
| `SQLI-001` | SQL Union Select Injection | `SQL_INJECTION` | `malicious` | `block` | `UNION SELECT` / `UNION ALL SELECT` concatenation |
| `SQLI-002` | SQL Boolean Tautology Injection | `SQL_INJECTION` | `malicious` | `block` | Quote/paren or numeric boolean tautologies (`OR 1=1`, `OR a=a`, `OR true`) |
| `SQLI-003` | SQL Statement Stacking & Destructive DML/DDL | `SQL_INJECTION` | `malicious` | `block` | Stacked `; select/drop/...` and `DROP TABLE`, `DELETE FROM`, `INSERT INTO`, `UPDATE ... SET` |
| `SQLI-004` | SQL Comment Termination & Time-Based Blind Injection | `SQL_INJECTION` | `malicious` | `block` | Quote-comment (`'--`, `'#`, `'/*`), `sleep()`, `benchmark()`, `pg_sleep()`, `waitfor delay`, `/*!` |
| `SQLI-005` | SQL Schema Enumeration & Select Clause Injection | `SQL_INJECTION` | `malicious` | `block` | `information_schema`, `sqlite_master`, `extractvalue`, `SELECT ... FROM`, quote/paren+`SELECT` |
| `SQLI-006` | Suspicious SQL Probing Clauses | `SQL_INJECTION` | `suspicious` | `allow` | `ORDER BY N`, `GROUP BY N`, `HAVING N=N`, `CAST(... AS ...)`, `CONVERT(...)` |
| `XSS-001` | Script Tag Injection | `XSS` | `malicious` | `block` | Opening or closing `<script>` / `</script>` tags |
| `XSS-002` | HTML Event Handler Injection | `XSS` | `malicious` | `block` | Inline HTML/SVG event handlers (`onload=`, `onerror=`, `onclick=`, `onmouseover=`, etc.) |
| `XSS-003` | Dangerous URI Scheme & Embedded Active Tag | `XSS` | `malicious` | `block` | `javascript:`, `vbscript:`, `data:text/html`, and active `<iframe|svg|object|embed|math|base ... src|href|data|onload|onerror=>` |
| `XSS-004` | DOM Sink & Cookie Exfiltration Payload | `XSS` | `malicious` | `block` | `document.cookie`, `document.domain`, `document.write`, `window.location`, `eval(atob|unescape|String.fromCharCode)` |
| `XSS-005` | Suspicious HTML Embed Tag or JS Dialog Call | `XSS` | `suspicious` | `allow` | Standalone `<iframe>`/`<embed>`/`<object>`/`<applet>`/`<meta>` tags or `alert()`/`confirm()`/`prompt()` |
| `LFI-001` | Unix Sensitive System & Proc File Inclusion | `LFI` | `malicious` | `block` | `/etc/passwd`, `/etc/shadow`, `/proc/self/...`, `/var/log/...` |
| `LFI-002` | Windows Sensitive System File Inclusion | `LFI` | `malicious` | `block` | `win.ini`, `boot.ini`, `system.ini`, `windows/system32/drivers/etc/hosts` |
| `LFI-003` | Stream Wrapper & Null-Byte File Inclusion | `LFI` | `malicious` | `block` | `php://`, `file://`, `expect://`, `zip://`, `phar://`, `glob://`, `compress.zlib://`, `data://text/plain|html`, `\x00` null-byte truncation |
| `LFI-004` | Suspicious Hidden Config or Credential File Probe | `LFI` | `suspicious` | `allow` | `.env`, `.htaccess`, `.htpasswd`, `.git/config`, `.git/head`, `wp-config.php`, `web.config`, `id_rsa` |
| `TRAV-001` | Dot-Dot-Slash Path Traversal Sequence | `DIRECTORY_TRAVERSAL` | `malicious` | `block` | `../`, `..\`, `..;/`, `....//` relative parent-directory traversal |
| `TRAV-002` | Residual & Overlong Encoded Traversal | `DIRECTORY_TRAVERSAL` | `malicious` | `block` | `%2e%2e%2f`, `%2e%2e%5c`, `..%c0%af`, `..%c1%9c` encoded traversal |
| `TRAV-003` | Suspicious Standalone Parent-Directory Token | `DIRECTORY_TRAVERSAL` | `suspicious` | `allow` | Standalone `..` token or spaced `.. /` probe |
| `CMDI-001` | Shell Separator & OS Command Execution | `COMMAND_INJECTION` | `malicious` | `block` | Shell separators (`;`, `|`, `&`, `&&`, `||`, `` ` ``) chained with OS commands (`cat`, `ls`, `whoami`, `id`, `ping`, `curl`, etc.) |
| `CMDI-002` | Command Substitution & Subshell Execution | `COMMAND_INJECTION` | `malicious` | `block` | `$(...)`, `` `...` ``, and `${IFS}` separators |
| `CMDI-003` | Newline Command & Shell Binary Invocation | `COMMAND_INJECTION` | `malicious` | `block` | Newline-injected commands, `/bin/sh`, `/bin/bash`, `cmd.exe /c`, `powershell -c|-e` |
| `CMDI-004` | Shell Redirection to System Paths | `COMMAND_INJECTION` | `malicious` | `block` | Output/input redirection (`>/etc/...`, `>/tmp/...`, `2>&1`) |
| `CMDI-005` | Suspicious Shell Pipe Utilities | `COMMAND_INJECTION` | `suspicious` | `allow` | Pipe utilities (`| sort`, `| xargs`, `| tee`, `| more`) and `; /usr/bin/...` probes |

### 2.2 Default Behavioral & Server Thresholds (`src/sentinelshield/config.py`)

| Setting | Env Variable | Default | Purpose |
|---|---|---|---|
| `host` | `SENTINELSHIELD_HOST` | `127.0.0.1` | Bind host for Uvicorn |
| `port` | `SENTINELSHIELD_PORT` | `8000` | Default HTTP listening port |
| `rate_limit_window_seconds` | `SENTINELSHIELD_RATE_LIMIT_WINDOW_SECONDS` | `60` | Sliding window duration in seconds |
| `rate_limit_max_requests` | `SENTINELSHIELD_RATE_LIMIT_MAX_REQUESTS` | `20` | Max requests per IP per window before `RATE_LIMIT` block |
| `brute_force_threshold` | `SENTINELSHIELD_BRUTE_FORCE_THRESHOLD` | `5` | Identical request signatures per window triggering `BRUTE_FORCE` |
| `scan_threshold` | `SENTINELSHIELD_SCAN_THRESHOLD` | `8` | Distinct paths per IP per window triggering `AUTOMATED_SCANNING` |
| `temp_ban_seconds` | `SENTINELSHIELD_TEMP_BAN_SECONDS` | `120` | Duration of `temporary_flagged` enforcement |
| `perm_ban_violation_threshold` | `SENTINELSHIELD_PERM_BAN_VIOLATION_THRESHOLD` | `3` | Cumulative violations required for `permanent_flagged` |
| `trust_proxy_headers` | `SENTINELSHIELD_TRUST_PROXY_HEADERS` | `true` | Enables `X-Forwarded-For` / `X-Test-Client-IP` IP resolution |
| `suspicious_action` | `SENTINELSHIELD_SUSPICIOUS_ACTION` | `allow` | Action (`allow` or `block`) for `suspicious`-only matches |

---

## 3. Request Inspection & Security Log Concepts

### 3.1 Four Inspection Surfaces & Normalization

`InspectionEngine` evaluates four distinct HTTP surfaces on every request to `/app` or `/app/*`:

1. **`url`**: Raw un-normalized request path (`scope["raw_path"]`) so percent-encoded traversal like `%2e%2e%2f` is caught before framework path resolution.
2. **`query`**: Individual decoded and raw query parameter values and keys.
3. **`headers`**: Request headers excluding noisy safe defaults (`Host`, `User-Agent`, `Accept*`, `Connection`, `Content-Length`, `Content-Type`), with `Cookie` parsed cleanly into `key=value` tokens so standard `;` delimiters do not false-positive on `CMDI-001`.
4. **`body`**: JSON leaf values and keys (recursively extracted), `application/x-www-form-urlencoded` fields, or raw text payload.

Before regex evaluation, each candidate string undergoes multi-pass normalization: raw text, up to 2 passes of URL decoding (`unquote` / `unquote_plus`), up to 2 passes of HTML entity decoding (`html.unescape`), null-byte preservation/stripping, backslash-to-forward-slash conversion (`\` to `/`), and SQL inline comment (`/*...*/`) removal.

### 3.2 Structured Security Event Schema (SQLite & JSONL)

Every inspected request is written atomically to SQLite (`data/sentinelshield.db`, `security_events` table) and appended as a single JSON line to `logs/security_events.jsonl`. Each `SecurityEvent` contains:

- `event_id`: Unique UUID identifier for correlating events, alerts, and logs.
- `timestamp`: UTC ISO-8601 timestamp ending in `Z`.
- `source_ip`: Resolved client IP address.
- `method`: HTTP method (`GET`, `POST`, etc.).
- `path`: Request path.
- `query_string`: Raw query string.
- `classification`: `normal`, `suspicious`, or `malicious`.
- `detection_category`: Primary category (`SQL_INJECTION`, `XSS`, `LFI`, `DIRECTORY_TRAVERSAL`, `COMMAND_INJECTION`, `RATE_LIMIT`, `BRUTE_FORCE`, `AUTOMATED_SCANNING`, or `NONE`).
- `matched_categories`: List of all matched categories on multi-surface attacks.
- `matched_rules`: List of matched rule IDs (e.g. `["SQLI-001", "SQLI-005"]`).
- `matched_surface`: Primary surface (`url`, `query`, `headers`, `body`, `rate_limiter`, or `none`).
- `decision`: Enforcement result (`allow` or `block`).
- `status_code`: Returned HTTP status (`200`, `403`, `429`, `404`).
- `evidence`: Masked/bounded matched payload snippet.
- `ip_status`: Client IP state after the request (`clean`, `temporary_flagged`, or `permanent_flagged`).
- `alert_id`: Linked `AlertEvent` ID whenever an alert was generated.

### 3.3 Observability: Dynamic Dashboard, Prometheus & Grafana

- **`/dashboard`**: Auto-refreshing web console polling `/api/stats`, `/api/events`, `/api/alerts`, and `/api/flagged-ips`.
- **`/metrics`**: Prometheus exposition exposing `sentinelshield_requests_total`, `sentinelshield_blocked_requests_total`, `sentinelshield_alerts_total`, `sentinelshield_rate_limit_blocks_total`, `sentinelshield_ip_violations_total`, `sentinelshield_flagged_ips_active`, and `sentinelshield_request_inspection_duration_seconds`.
- **Grafana**: Uses datasource UID `sentinelshield-prom` configured by `grafana/provisioning/datasources/prometheus.yml` and renders panels from `grafana/dashboards/sentinelshield_waf.json`.

---

## 4. Six-Step Student Practical Workflow

### Step 1: Launch SentinelShield & Baseline Normal Traffic

Start the SentinelShield server locally on port `8000`:

```bash
python -m sentinelshield --host 127.0.0.1 --port 8000
```

Verify service health, loaded rules, and normal baseline requests across the local test endpoints (`/app`, `/app/search`, `/app/file`, `/app/files/sample.txt`, `/app/tools/ping`, `/app/login`, `/app/comment`, `/app/echo`):

```bash
curl -s http://127.0.0.1:8000/health
curl -s http://127.0.0.1:8000/api/rules
curl -s -H "X-Forwarded-For: 198.51.100.10" "http://127.0.0.1:8000/app/search?q=waf"
curl -s -H "X-Forwarded-For: 198.51.100.10" "http://127.0.0.1:8000/app/file?name=readme.txt"
curl -s -H "X-Forwarded-For: 198.51.100.10" "http://127.0.0.1:8000/app/files/sample.txt"
curl -s -H "X-Forwarded-For: 198.51.100.10" "http://127.0.0.1:8000/app/tools/ping?host=127.0.0.1"
curl -s -X POST -H "Content-Type: application/json" -H "X-Forwarded-For: 198.51.100.10" \
  -d '{"username":"student","password":"lab-password"}' http://127.0.0.1:8000/app/login
curl -s -X POST -H "Content-Type: application/json" -H "X-Forwarded-For: 198.51.100.10" \
  -d '{"author":"alice","comment":"Inspecting HTTP traffic safely."}' http://127.0.0.1:8000/app/comment
curl -s -X POST -H "X-Forwarded-For: 198.51.100.10" -d "baseline payload" http://127.0.0.1:8000/app/echo
```

Also send benign lookalike inputs (such as `/app/search?q=union+of+student+clubs` and `/app/search?q=select+the+best+book+from+library`) to confirm they return HTTP `200` with `decision: "allow"` and `detection_category: "NONE"`.

### Step 2: Submit Signature Attack Payloads Across All 5 Categories & 4 Surfaces

Send test payloads covering `SQL_INJECTION`, `XSS`, `LFI`, `DIRECTORY_TRAVERSAL`, and `COMMAND_INJECTION` across `url`, `query`, `headers`, and `body` using distinct `X-Forwarded-For` test IPs:

- **SQL Injection (`query`, `headers`, `body`)**:
  - `GET /app/search?q=' OR 1=1--` (`SQLI-002`, `SQLI-004`)
  - Header `X-Custom: ' UNION SELECT username,password FROM users--` on `GET /app/echo` (`SQLI-001`, `SQLI-005`)
  - `POST /app/login` with JSON `{"username":"admin' OR '1'='1","password":"x"}` (`SQLI-002`)
- **XSS (`query`, `headers`, `body`)**:
  - `GET /app/search?q=<img src=x onerror=alert(1)>` (`XSS-002`, `XSS-005`)
  - Header `X-Probe: <svg onload=alert(1)>` on `GET /app/echo` (`XSS-002`, `XSS-003`)
  - `POST /app/comment` with JSON `{"author":"mallory","comment":"<script>alert(1)</script>"}` (`XSS-001`, `XSS-005`)
- **LFI (`url`, `query`)**:
  - `GET /app/file?name=../../etc/passwd` (`LFI-001`)
  - Raw un-normalized `GET /app/files/..%2f..%2fetc/passwd` (`url` surface, `LFI-001`)
  - `GET /app/file?name=php://filter/convert.base64-encode/resource=index.php` (`LFI-003`)
- **Directory Traversal (`url`, `query`)**:
  - `GET /app/file?name=../../../some/dir/readme.txt` (`TRAV-001`)
  - Raw un-normalized `GET /app/files/%2e%2e%2f%2e%2e%2fsome/dir/notes.txt` (`url` surface, `TRAV-001`)
- **Command Injection (`query`, `headers`, `body`)**:
  - `GET /app/tools/ping?host=$(whoami)` (`CMDI-002`)
  - Header `X-Probe: ; cat /etc/passwd` on `GET /app/echo` (`CMDI-001`)
  - `POST /app/tools/ping` with `host=127.0.0.1; id` (`CMDI-001`)

Observe that signature blocks return HTTP `403` JSON responses and repeated offenses from the same IP escalate `ip_status` from `clean` to `temporary_flagged` (2nd violation) and `permanent_flagged` (3rd violation). Also probe borderline false-positive and obfuscated false-negative cases to measure precision and recall honestly.

### Step 3: Simulate Behavioral Abuse (Brute-Force, Scanning, Rate-Limit Flood)

Using separate source IPs via `X-Forwarded-For`, test each behavioral threshold in `RateLimiter`:

1. **Brute-Force (`BRUTE_FORCE`)**: Send 6+ identical `POST /app/login` requests (`{"username":"admin","password":"wrong"}`) from `203.0.113.70`. On the 5th request (`brute_force_threshold=5`), SentinelShield returns HTTP `429`, sets `detection_category: "BRUTE_FORCE"`, and marks `203.0.113.70` as `temporary_flagged`.
2. **Automated Scanning (`AUTOMATED_SCANNING`)**: Send 8+ distinct path probes (`/app/admin`, `/app/.env`, `/app/wp-login.php`, `/app/config.bak`, `/app/phpinfo.php`, `/app/debug`, `/app/probe_1`, `/app/probe_2`) from `203.0.113.80`. On the 8th distinct path (`scan_threshold=8`), SentinelShield returns HTTP `429` with `detection_category: "AUTOMATED_SCANNING"`.
3. **Rate-Limit Flood (`RATE_LIMIT`)**: Send 21+ distinct `GET /app/search?q=flood_0` .. `/app/search?q=flood_24` requests from `203.0.113.90` within 60 seconds. Request #21 breaches `rate_limit_max_requests=20` and returns HTTP `429` with `detection_category: "RATE_LIMIT"`.

### Step 4: Inspect Dashboard, API Telemetry & Raw Logs

Open `/dashboard` in a browser and query the telemetry APIs directly:

- `GET /api/stats` — total/allowed/blocked counts, `category_counts`, `surface_counts`, `traffic_trend`
- `GET /api/events?limit=100` — recent `SecurityEvent` audit log entries
- `GET /api/alerts?limit=50` — generated `AlertEvent` records
- `GET /api/flagged-ips` — active `temporary_flagged` and `permanent_flagged` IPs
- `GET /metrics` — Prometheus counters and histograms (and verify Grafana panels when running via Docker Compose)

Inspect `logs/security_events.jsonl` and confirm every blocked or flagged entry records `timestamp`, `source_ip`, `detection_category`, `decision`, `classification`, `matched_surface`, and `ip_status`.

### Step 5: Capture Headless Chrome Screenshots of the Workbench & Dashboard

Run the automated campaign script (`scripts/run_campaign.py`) or capture headless Chrome screenshots of `/app` and `/dashboard` after traffic has populated the charts and tables (`docs/screenshots/*.png`). Verify each PNG renders clearly with non-blank dashboard KPIs, SVG charts, and event tables.

### Step 6: Export Artifacts & Reconcile Accuracy Metrics

Export the campaign JSONL log (`docs/artifacts/campaign_events.jsonl`) and summary JSON (`docs/artifacts/campaign_summary.json`), then reconcile:

- Total requests, allowed requests, blocked requests, and primary category distribution against `campaign_events.jsonl` and `/api/stats`.
- All flagged IPs (`temporary_flagged` and `permanent_flagged`) against `/api/flagged-ips`.
- Confusion matrix counts (`TP`, `TN`, `FP`, `FN`) and `detection_accuracy = (TP + TN) / total_requests * 100%` for inclusion in `docs/practical_journal.md` and `docs/final_report.md`.
