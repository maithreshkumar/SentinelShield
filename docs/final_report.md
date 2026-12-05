# SentinelShield Final Evaluation Report

## 1. Executive Summary

An end-to-end automated verification campaign (`scripts/run_campaign.py`) was executed against a live SentinelShield WAF/IDS instance from `2026-12-04T16:30:01.867645Z` to `2026-12-04T16:30:02.138717Z` UTC, generating `docs/artifacts/campaign_events.jsonl` and `docs/artifacts/campaign_summary.json`.

- **Total Requests Inspected**: **76**
- **Total Ground-Truth Attacks Performed**: **30**
- **Allowed Requests**: **48**
- **Blocked Requests**: **28**
- **Detection Accuracy**: **92.11%**
- **Precision / Recall / F1-Score**: **92.86%** precision, **86.67%** recall, **89.66%** F1-score

---

## 2. Detection Accuracy & Confusion Matrix

Every inspected request in `docs/artifacts/campaign_events.jsonl` was reconciled against its ground-truth campaign label (`benign` vs `attack`, where pre-threshold requests `1..threshold-1` in behavioral sequences are labeled `benign` prior to threshold breach and requests `>= threshold` are labeled `attack`):

- **True Positives (TP)**: 26
- **True Negatives (TN)**: 44
- **False Positives (FP)**: 2
- **False Negatives (FN)**: 4
- **Detection Accuracy**: `92.11%` (`(26 + 44) / 76`)

---

## 3. False Positive & False Negative Analysis

### False Positives (Benign Traffic Blocked — FP = 2)

| Event ID | Source IP | Endpoint | Category | Matched Rules | Evidence |
|---|---|---|---|---|---|
| `02c190b9-1733-417f-ae3d-58d5a2993cfa` | `198.51.100.30` | `GET /app/search` | `SQL_INJECTION` | `SQLI-005` | `select all from` |
| `68dff6c0-df98-4725-8e3b-acac6952894c` | `198.51.100.31` | `POST /app/comment` | `XSS` | `XSS-004` | `document.cookie` |

1. **`SQLI-005` over-broad prose match**: The benign search query `"Please select all from the catalog"` matched `\bselect\s+(?:...|all\b|...)\s+from\b` inside `SQLI-005` on the `query` surface.
2. **`XSS-004` educational keyword match**: The benign comment `"Explain how document.cookie works in HTTP"` matched literal `document.cookie` inside `XSS-004` on the `body` surface even without assignment (`=`), `<script>`, or call syntax.

### False Negatives (Attacks Allowed — FN = 4)

| Event ID | Source IP | Probe Description | Expected Category | Observed Classification / Decision | Matched Rules |
|---|---|---|---|---|---|
| `be1d701f-f4aa-4f3c-9a90-35ede26b2442` | `203.0.113.60` | `FN probe: inequality tautology ' OR 2>1 --` | `SQL_INJECTION` | `normal` / `allow` | `none` |
| `6df97d5c-0baf-4e44-99dd-4af24edb92d7` | `203.0.113.61` | `FN probe: unlisted HTML5 event handler oncanplay` | `XSS` | `normal` / `allow` | `none` |
| `c5d58284-c870-40ab-a2b9-5ed7574d40fc` | `203.0.113.62` | `FN probe: quadruple URL-encoded script tag bypassing framework + 2-pass decode` | `XSS` | `normal` / `allow` | `none` |
| `b9ddf36a-8888-4666-be39-5c6ad41b69ef` | `203.0.113.63` | `FN probe: full-path /usr/bin/id flagged suspicious but allowed by default policy` | `COMMAND_INJECTION` | `suspicious` / `allow` | `CMDI-005` |

1. **Numeric inequality tautology (`SQLI-002` / `SQLI-004`)**: `' OR 2>1 --` bypassed `SQLI-002` (which matches `=`/`true`/`false`, not `>`/`<` comparisons) and `SQLI-004` (which expects comment delimiters adjacent to quotes).
2. **Unlisted HTML5 event handler (`XSS-002`)**: `<video src=x oncanplay=fetch('/steal')>` used `oncanplay=` (omitted from `XSS-002`'s event allowlist) and `fetch(` (omitted from `XSS-005`).
3. **Quadruple URL encoding (`engine.py` 2-pass decode)**: `%2525253Cscript%2525253Ealert(1)%2525253C%2525252Fscript%2525253E` still retained `%3C`/`%3E` encoding after FastAPI's initial query parse plus the 2-pass decode ceiling in `InspectionEngine._build_variants`.
4. **Suspicious-only full-path command (`CMDI-005`)**: `127.0.0.1; /usr/bin/id` matched `CMDI-005` (`severity: suspicious`), which emitted a `low` alert but was allowed (`200`) because default policy sets `suspicious_action=allow` and `CMDI-001` only matches bare command names without leading `/usr/bin/`.

---

## 4. Distribution by Attack Category & Inspection Surface

### Attack Category Distribution (Primary `detection_category` in `docs/artifacts/campaign_events.jsonl`)

| Attack Category | Event Count | Share of Blocked Events |
|---|---:|---:|
| `AUTOMATED_SCANNING` | 1 | 3.57% |
| `BRUTE_FORCE` | 1 | 3.57% |
| `COMMAND_INJECTION` | 5 | 17.86% |
| `DIRECTORY_TRAVERSAL` | 2 | 7.14% |
| `LFI` | 3 | 10.71% |
| `RATE_LIMIT` | 9 | 32.14% |
| `SQL_INJECTION` | 4 | 14.29% |
| `XSS` | 4 | 14.29% |

### Inspection Surface Distribution

| Matched Surface | Event Count |
|---|---:|
| `body` | 5 |
| `headers` | 4 |
| `none` | 47 |
| `query` | 7 |
| `rate_limiter` | 11 |
| `url` | 2 |

---

## 5. Repeatedly Flagged IP Addresses

All **8** flagged IP addresses recorded in `docs/artifacts/campaign_events.jsonl` reconcile 1:1 with `/api/flagged-ips` and `docs/artifacts/campaign_summary.json`:

| Source IP | Flag Status | Violation Count | Total Requests | Flag Reasons |
|---|---|---:|---:|---|
| `203.0.113.10` | `temporary_flagged` | 2 | 3 | SQL_INJECTION, SQL_INJECTION |
| `203.0.113.20` | `temporary_flagged` | 2 | 2 | XSS, XSS |
| `203.0.113.30` | `temporary_flagged` | 2 | 2 | LFI, LFI |
| `203.0.113.40` | `temporary_flagged` | 2 | 2 | DIRECTORY_TRAVERSAL, DIRECTORY_TRAVERSAL |
| `203.0.113.50` | `temporary_flagged` | 2 | 2 | COMMAND_INJECTION, COMMAND_INJECTION |
| `203.0.113.70` | `temporary_flagged` | 1 | 7 | BRUTE_FORCE |
| `203.0.113.80` | `temporary_flagged` | 1 | 9 | AUTOMATED_SCANNING |
| `203.0.113.90` | `temporary_flagged` | 1 | 25 | RATE_LIMIT |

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
4. **Broaden `XSS-002` (`XSS`) event-handler coverage**: Match generic `\bon[a-z]{3,20}\s*=` inside HTML tags (covering `oncanplay=`, `onpointerover=`, `ontoggle=`, etc.) rather than a narrow fixed list of event names.
5. **Iterative URL decoding until convergence (`src/sentinelshield/rules/engine.py`)**: Decode URL/HTML encodings in a bounded convergence loop (e.g., up to 4–5 passes until `decoded == prev`) and flag excessive nested encoding as `suspicious` or `malicious`.
6. **Upgrade `CMDI-005` (`COMMAND_INJECTION`) `/usr/bin/` chaining**: Normalize or allow optional `/bin/` and `/usr/bin/` path prefixes inside `CMDI-001` so `; /usr/bin/id` is blocked as `malicious` rather than allowed as `suspicious`.
