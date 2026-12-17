# Internal Contracts

These JSON contracts are shared between backend, scanner, and AI agents. They are plain dicts passed through Celery; no cross-package imports.

## Scanner entry point

Module: `scanner.api`  
Function: `execute_scan(job: dict) -> dict` (synchronous, safe to call in a Celery worker).

### Job payload

```json
{
  "job_id": "uuid",
  "scan_id": "uuid",
  "organization_id": "uuid",
  "asset_id": "uuid",
  "target": {
    "type": "domain | ip",
    "value": "example.com",
    "authorized_scope": ["example.com"]
  },
  "authorization": {
    "grant_id": "uuid",
    "token": "short-lived signed token",
    "expires_at": "2026-01-01T00:00:00Z"
  },
  "policy": {
    "modules": ["dns", "tls", "http", "network", "web", "tech"],
    "max_duration_seconds": 900,
    "http_rate_limit_per_second": 5,
    "max_concurrency": 4,
    "max_redirects": 0,
    "max_response_bytes": 1048576,
    "max_discovered_assets": 25,
    "ports": [80, 443],
    "nmap_profile": "safe",
    "zap_enabled": false
  },
  "deadline": "2026-01-01T00:15:00Z"
}
```

### Result payload

```json
{
  "job_id": "uuid",
  "scan_id": "uuid",
  "status": "completed | failed | cancelled",
  "started_at": "iso",
  "finished_at": "iso",
  "module_results": [
    {
      "module": "dns",
      "status": "ok | skipped | error",
      "data": {},
      "findings": [
        {
          "rule_id": "DNS_NO_DMARC",
          "title": "DMARC record missing",
          "description": "No DMARC policy was found.",
          "severity": "MEDIUM",
          "confidence": "confirmed | potential",
          "cvss": null,
          "cwe": null,
          "evidence": {},
          "recommendation": "Publish a DMARC record."
        }
      ]
    }
  ],
  "errors": [],
  "metrics": {"requests": 12, "bytes": 12345}
}
```

Severity enum: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`.

## AI service functions

Module: `backend.app.ai.services`  
Functions: `analyze(payload: dict) -> dict`, `remediate(payload: dict) -> dict`.

Input includes finding fields from the scanner result plus org context (no secrets). Output:

```json
{
  "analysis_id": "uuid",
  "finding": "...",
  "risk": "...",
  "recommendation": "...",
  "implementation": ["Nginx example", "Apache example"],
  "confidence": "high | medium | low",
  "confirmed": true,
  "usage": {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0},
  "provider": "openai-compatible | anthropic | none"
}
```

When no provider is configured, raise `AIConfigurationError` (mapped to `503 AI_NOT_CONFIGURED`). Never fabricate output.

## Celery queues

| Queue | Tasks |
|---|---|
| `api` | reports, notifications, AI analysis, maintenance |
| `scans` | scan orchestration |
| `scanner` | scanner execution (restricted worker) |
| `beat` | scheduled scans, hash-chain verification |

## Environment variables

See `.env.example`. Scanner workers receive only gate/proxy URLs, a service credential, and limits — never database or Redis URLs.
