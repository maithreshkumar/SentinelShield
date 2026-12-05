# How to Start SentinelShield

## 1. Quick Start (Local Python Server)

From the project root (`e:\SentinelShield`):

```powershell
python -m sentinelshield
```

The server starts on **`http://127.0.0.1:8000`**.

> If dependencies are not yet installed:
> ```powershell
> pip install -r requirements.txt
> pip install -e . --no-build-isolation --no-deps
> ```

---

## 2. Key URLs

| Page / Endpoint | URL | Description |
|---|---|---|
| **Test Workbench** | `http://127.0.0.1:8000/app` | Interactive UI to send normal, attack, or burst requests |
| **Dynamic Web Dashboard** | `http://127.0.0.1:8000/dashboard` | Live attack counts, category breakdowns, flagged IPs, and logs |
| **Prometheus Metrics** | `http://127.0.0.1:8000/metrics` | Prometheus text exposition metrics |
| **Health Check** | `http://127.0.0.1:8000/health` | Service health status |

---

## 3. Optional: Start with Prometheus & Grafana (Docker Compose)

```powershell
docker compose up -d
```

- **SentinelShield:** `http://127.0.0.1:8000`
- **Prometheus:** `http://127.0.0.1:9090`
- **Grafana:** `http://127.0.0.1:3000`

---

## 4. Run the Automated Test Suite

```powershell
python -m pytest -q
```
