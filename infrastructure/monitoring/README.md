# Monitoring assets

These files assume an existing Prometheus + Grafana installation. SentinelX
does not ship a Prometheus server in `docker-compose.yml` to avoid publishing
another port on the rootless Podman host.

## Required metric sources

| Metric | Source | Notes |
|---|---|---|
| `up{job=~"sentinelx-.*"}` | Prometheus scrape config | Scrape each service's internal metrics endpoint on the `app`/`data` networks. |
| `probe_success` | Blackbox exporter | Probe `https://localhost:8443/api/health` from the Prometheus host. |
| `scan_queue_depth{queue=...}` | Backend/Celery exporter | If unavailable, derive from `redis_list_length{key=~"api|scans|scanner"}` in redis_exporter and relabel to `scan_queue_depth`. |
| `auth_attempts_total{result="success|failure"}` | Backend metrics | Auth failure-rate alert is inert until this counter exists; do not replace it with guessed numbers. |
| `egress_denied_total{reason=...}` | Egress proxy metrics | Every denial should also produce an audit event. |

## Load the rules

```bash
promtool check rules infrastructure/monitoring/prometheus/alerts.yml
# In Prometheus configuration:
# rule_files:
#   - /etc/prometheus/rules/sentinelx-alerts.yml
```

Import `grafana/dashboards/sentinelx-health.json` via Grafana's JSON dashboard
import (datasource UID `prometheus`, adjust if your instance differs).

Alert annotations link to `docs/DEPLOYMENT.md#operational-runbook`.
