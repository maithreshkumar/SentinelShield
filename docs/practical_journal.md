# SentinelShield Student Practical Journal

## 1. Purpose of the Experiment

The purpose of this laboratory experiment is to deploy, exercise, and evaluate **SentinelShield**, an educational Intrusion Detection and Web Protection System (lightweight Web Application Firewall), against realistic normal traffic, multi-surface injection attacks, and stateful behavioral abuse. By executing a structured 6-step campaign against the live local test application (`/app/*`), inspecting the dynamic web dashboard (`/dashboard`) and Prometheus metrics (`/metrics`), and auditing raw structured logs (`docs/artifacts/campaign_events.jsonl`), this journal documents how signature inspection and sliding-window rate limiting cooperate to protect web endpoints.

---

## 2. Tools & Environment Used

| Component | Role in Experiment |
|---|---|
| **FastAPI & Uvicorn** | Serves the `/app/*` test application, `/dashboard`, `/api/*`, and `SentinelShieldMiddleware` ASGI pipeline (`0.1.0`, 23 signature rules loaded). |
| **InspectionEngine (`PyYAML` + regex)** | Normalizes `url`, `query`, `headers`, and `body` surfaces and evaluates 23 signatures across 5 attack categories. |
| **RateLimiter State Machine** | Tracks per-IP sliding-window quotas (`20` req/60s), `BRUTE_FORCE` (`5`), `AUTOMATED_SCANNING` (`8`), and temporary/permanent IP bans. |
| **SQLite & JSONL (`SecurityRepository`)** | Persists every inspected request atomically to SQLite and appends structured `SecurityEvent` lines to JSONL. |
| **Prometheus & Grafana** | Exports 7 `sentinelshield_*` metrics at `/metrics` for Prometheus scraping and Grafana (`sentinelshield_waf.json`) visualization. |
| **`scripts/run_campaign.py` (`httpx` + `http.client`)** | Automates the 6-step HTTP campaign, including raw un-normalized `%2f` URL traversal requests. |
| **Google Chrome (Headless) & Pillow** | Captures and validates non-blank PNG screenshots of `/app` and `/dashboard`. |

---

## 3. Step-by-Step Execution & Observations

### Step 1: Launch Server & Baseline Normal Traffic

Started an isolated SentinelShield Uvicorn instance (`2026-12-04T16:30:01.867645Z` UTC), verified `GET /health` (`status: ok`, `23` rules loaded) and `GET /api/rules`, and submitted **13** baseline requests across `/app`, `/app/search`, `/app/file`, `/app/files/sample.txt`, `/app/tools/ping`, `/app/login`, `/app/comment`, and `/app/echo` (including benign lookalike queries such as `O'Reilly`, `union of student clubs`, `select the best book from library`, `order by name`, and `<b>HTML tags</b>`).

- **Observation**: All **13** baseline and lookalike requests returned HTTP `200` with `decision: "allow"`, `classification: "normal"`, and `detection_category: "NONE"`.

![SentinelShield Test Application Workbench (/app)](screenshots/01_test_workbench.png)

### Step 2: Signature Attack Payloads & Borderline Probes

Submitted **22** targeted requests spanning all 5 signature categories (`SQL_INJECTION`, `XSS`, `LFI`, `DIRECTORY_TRAVERSAL`, `COMMAND_INJECTION`) and all 4 inspection surfaces (`url`, `query`, `headers`, `body`), alongside 2 benign false-positive probes and 4 obfuscated/borderline false-negative probes.

- **Observation**: **18** requests were blocked (`403` on signature matches; `429` on a post-ban follow-up from `203.0.113.10`), while **4** borderline false-negative probes returned HTTP `200` (`allow`). Repeat signature attackers (`203.0.113.10`, `203.0.113.20`, `203.0.113.30`, `203.0.113.40`, `203.0.113.50`) escalated to `temporary_flagged` upon their 2nd violation.

### Step 3: Behavioral Abuse Simulation (Brute-Force, Scanning & Rate-Limit Flood)

Executed **41** behavioral requests across three dedicated attacker IPs:
- `203.0.113.70`: 7 identical `POST /app/login` attempts (requests 1–4 allowed `200`; #5 blocked `429` as `BRUTE_FORCE`; #6–7 blocked `429` as `RATE_LIMIT`).
- `203.0.113.80`: 9 distinct `/app/probe_*` paths (requests 1–7 allowed `404`; #8 blocked `429` as `AUTOMATED_SCANNING`; #9 blocked `429` as `RATE_LIMIT`).
- `203.0.113.90`: 25 distinct `GET /app/search?q=flood_*` requests (requests 1–20 allowed `200`; #21–25 blocked `429` as `RATE_LIMIT`).

- **Observation**: Behavioral thresholds triggered deterministically at the exact configured counts (`5`, `8`, `20`), flagging all three abusive IPs (`temporary_flagged`).

### Step 4: Dashboard, API & Prometheus Telemetry Inspection

Queried `/api/stats`, `/api/events`, `/api/alerts`, `/api/flagged-ips`, and `/metrics` (146 Prometheus metric series emitted) and opened `/dashboard` in headless Chrome.

- **Observation**: Across **76** total inspected requests, `/api/stats` reported **48** allowed requests, **28** blocked requests, and **8** flagged IPs (`203.0.113.10`, `203.0.113.20`, `203.0.113.30`, `203.0.113.40`, `203.0.113.50`, `203.0.113.70`, `203.0.113.80`, `203.0.113.90`).

![SentinelShield Live Security Dashboard Overview (/dashboard)](screenshots/02_dashboard_overview.png)

### Step 5: Headless Chrome Visual Verification of Flagged IPs & Events Table

Captured full-height dashboard telemetry (`03_dashboard_events_table.png`) confirming that the Flagged IPs table, Alerts feed, and Live Security Events table rendered cleanly with color-coded `allow` (`200`) and `block` (`403` / `429`) badges.

![SentinelShield Dashboard Flagged IPs, Alerts, and Security Events Table](screenshots/03_dashboard_events_table.png)

### Step 6: Raw Artifact Export & Log Interpretation

Exported `docs/artifacts/campaign_events.jsonl` (76 structured `SecurityEvent` lines) and `docs/artifacts/campaign_summary.json` (accuracy: **92.11%**).

#### Flagged IPs Observed in Campaign

| Source IP | Status | Violations | Total Requests | Reasons |
|---|---|---:|---:|---|
| `203.0.113.10` | `temporary_flagged` | 2 | 3 | SQL_INJECTION, SQL_INJECTION |
| `203.0.113.20` | `temporary_flagged` | 2 | 2 | XSS, XSS |
| `203.0.113.30` | `temporary_flagged` | 2 | 2 | LFI, LFI |
| `203.0.113.40` | `temporary_flagged` | 2 | 2 | DIRECTORY_TRAVERSAL, DIRECTORY_TRAVERSAL |
| `203.0.113.50` | `temporary_flagged` | 2 | 2 | COMMAND_INJECTION, COMMAND_INJECTION |
| `203.0.113.70` | `temporary_flagged` | 1 | 7 | BRUTE_FORCE |
| `203.0.113.80` | `temporary_flagged` | 1 | 9 | AUTOMATED_SCANNING |
| `203.0.113.90` | `temporary_flagged` | 1 | 25 | RATE_LIMIT |

---

## 4. Verbatim Security Log Snippets & Field Interpretation

Every JSONL line in `docs/artifacts/campaign_events.jsonl` records `decision`, `classification`, `detection_category`, `matched_surface`, and `ip_status` (alongside `event_id`, `timestamp`, `source_ip`, `status_code`, `matched_rules`, and `evidence`). Below are verbatim unedited entries from the live run:

**Normal baseline request (200 allow)** (`event_id`: `65b5afee-d8a1-4980-879f-e9fdc5b4fb8f`):

```json
{"event_id":"65b5afee-d8a1-4980-879f-e9fdc5b4fb8f","timestamp":"2026-12-04T16:30:01.867645Z","source_ip":"198.51.100.10","method":"GET","path":"/app","query_string":"","classification":"normal","detection_category":"NONE","matched_categories":[],"matched_rules":[],"matched_surface":"none","decision":"allow","status_code":200,"evidence":"","ip_status":"clean","alert_id":null}
```
**SQL Injection block (403 block)** (`event_id`: `5a3172e6-f048-4713-b7ee-55992510023e`):

```json
{"event_id":"5a3172e6-f048-4713-b7ee-55992510023e","timestamp":"2026-12-04T16:30:01.918723Z","source_ip":"203.0.113.10","method":"GET","path":"/app/search","query_string":"q=%27%20OR%201%3D1--","classification":"malicious","detection_category":"SQL_INJECTION","matched_categories":["SQL_INJECTION"],"matched_rules":["SQLI-002"],"matched_surface":"query","decision":"block","status_code":403,"evidence":"' OR 1=1","ip_status":"clean","alert_id":"d4333677-6788-4e2e-b7a7-d2a383654821"}
```
**XSS block (403 block)** (`event_id`: `d4bf4b1a-5dbb-42cc-b9bb-5a5ac786daa5`):

```json
{"event_id":"d4bf4b1a-5dbb-42cc-b9bb-5a5ac786daa5","timestamp":"2026-12-04T16:30:01.930342Z","source_ip":"203.0.113.20","method":"POST","path":"/app/comment","query_string":"","classification":"malicious","detection_category":"XSS","matched_categories":["XSS"],"matched_rules":["XSS-001","XSS-005"],"matched_surface":"body","decision":"block","status_code":403,"evidence":"<script>","ip_status":"clean","alert_id":"35bac8e9-26b5-4d31-a07d-92d214bd4cf0"}
```
**LFI raw URL block (403 block)** (`event_id`: `d59de87c-152b-4ed9-a4ae-93f672dbd181`):

```json
{"event_id":"d59de87c-152b-4ed9-a4ae-93f672dbd181","timestamp":"2026-12-04T16:30:01.953542Z","source_ip":"203.0.113.30","method":"GET","path":"/app/files/../../etc/passwd","query_string":"","classification":"malicious","detection_category":"LFI","matched_categories":["LFI","DIRECTORY_TRAVERSAL"],"matched_rules":["LFI-001","TRAV-001"],"matched_surface":"url","decision":"block","status_code":403,"evidence":"/etc/passwd","ip_status":"temporary_flagged","alert_id":"18fead42-bbc2-42a5-a36b-a9ad15813b7d"}
```
**Directory Traversal block (403 block)** (`event_id`: `feaf4c34-60f2-42ee-9739-0f116f58f6cb`):

```json
{"event_id":"feaf4c34-60f2-42ee-9739-0f116f58f6cb","timestamp":"2026-12-04T16:30:01.961299Z","source_ip":"203.0.113.40","method":"GET","path":"/app/file","query_string":"name=../../../some/dir/readme.txt","classification":"malicious","detection_category":"DIRECTORY_TRAVERSAL","matched_categories":["DIRECTORY_TRAVERSAL"],"matched_rules":["TRAV-001"],"matched_surface":"query","decision":"block","status_code":403,"evidence":"../","ip_status":"clean","alert_id":"460fea0a-a42c-4737-a7db-5d51274164f5"}
```
**Command Injection multi-surface block (403 block)** (`event_id`: `9062c28c-7d43-42ca-8404-124117a8138d`):

```json
{"event_id":"9062c28c-7d43-42ca-8404-124117a8138d","timestamp":"2026-12-04T16:30:01.986057Z","source_ip":"203.0.113.51","method":"GET","path":"/app/echo","query_string":"","classification":"malicious","detection_category":"COMMAND_INJECTION","matched_categories":["COMMAND_INJECTION","LFI"],"matched_rules":["LFI-001","CMDI-001"],"matched_surface":"headers","decision":"block","status_code":403,"evidence":"; cat","ip_status":"clean","alert_id":"c3940be1-15f7-4722-8a80-76036b275f10"}
```
**Brute-Force behavioral block (429 block)** (`event_id`: `81786c27-18ce-47ca-8bfc-a754cf677a62`):

```json
{"event_id":"81786c27-18ce-47ca-8bfc-a754cf677a62","timestamp":"2026-12-04T16:30:02.026299Z","source_ip":"203.0.113.70","method":"POST","path":"/app/login","query_string":"","classification":"malicious","detection_category":"BRUTE_FORCE","matched_categories":["BRUTE_FORCE"],"matched_rules":[],"matched_surface":"rate_limiter","decision":"block","status_code":429,"evidence":"Brute-force pattern detected: 5 identical requests in 60s","ip_status":"temporary_flagged","alert_id":"dc0bf264-9021-4d69-8775-43a64e6512c7"}
```
**Automated Scanning behavioral block (429 block)** (`event_id`: `685f3262-4428-4f8a-9088-8c871a864f2b`):

```json
{"event_id":"685f3262-4428-4f8a-9088-8c871a864f2b","timestamp":"2026-12-04T16:30:02.056722Z","source_ip":"203.0.113.80","method":"GET","path":"/app/probe_7","query_string":"","classification":"malicious","detection_category":"AUTOMATED_SCANNING","matched_categories":["AUTOMATED_SCANNING"],"matched_rules":[],"matched_surface":"rate_limiter","decision":"block","status_code":429,"evidence":"Automated scanning detected: 8 distinct paths in 60s","ip_status":"temporary_flagged","alert_id":"38c3e72e-7b0f-487e-a309-a5de5cf4bfea"}
```
**Rate-Limit flood block (429 block)** (`event_id`: `65013115-17f0-41e9-8f2e-8456f5c2c792`):

```json
{"event_id":"65013115-17f0-41e9-8f2e-8456f5c2c792","timestamp":"2026-12-04T16:30:01.924217Z","source_ip":"203.0.113.10","method":"GET","path":"/app/search","query_string":"q=postban_probe","classification":"malicious","detection_category":"RATE_LIMIT","matched_categories":["RATE_LIMIT"],"matched_rules":[],"matched_surface":"rate_limiter","decision":"block","status_code":429,"evidence":"IP is temporary_flagged (violations=2)","ip_status":"temporary_flagged","alert_id":"02b35c0b-d364-477b-b9b1-46205a12ad16"}
```

### Log Interpretation Notes

- **`decision` (`allow` vs `block`)**: `allow` permits downstream execution in `/app/*` (HTTP `200` or `404`), whereas `block` terminates the request inside `SentinelShieldMiddleware` with HTTP `403` (signature match) or HTTP `429` (behavioral threshold or active IP flag).
- **`classification` (`normal`, `suspicious`, `malicious`)**: Distinguishes clean baseline traffic (`normal`) from low-confidence rule probes (`suspicious`, allowed by default policy with a `low` alert) and confirmed attack payloads (`malicious`).
- **`detection_category`**: Records the highest-priority matched category (`COMMAND_INJECTION` > `LFI` > `SQL_INJECTION` > `XSS` > `DIRECTORY_TRAVERSAL`, or behavioral `BRUTE_FORCE` / `AUTOMATED_SCANNING` / `RATE_LIMIT`), or `NONE` for clean requests.
- **`matched_surface`**: Identifies whether the match occurred in `url` (raw percent-encoded path), `query`, `headers`, `body`, or `rate_limiter` (`none` when clean).
- **`ip_status`**: Tracks progression from `clean` to `temporary_flagged` after repeated signature violations or a behavioral threshold breach.
