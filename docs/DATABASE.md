# SentinelX Database Design

## Conventions

- UUID v4 primary keys on every table.
- `created_at`, `updated_at` timestamps (`timestamptz`, server default `now()`).
- Organization-owned tables have `organization_id uuid not null references organizations(id) on delete cascade`.
- Soft deletion via `deleted_at timestamptz` where user-visible history matters (`assets`, `organizations`, `scans`, `reports`, `vulnerabilities`).
- Indexes on all tenant + frequently filtered columns; unique constraints for natural keys.
- All schema changes go through Alembic; no `create_all` in production paths.

## Tables

| Table | Purpose | Key constraints |
|---|---|---|
| `users` | Identity, password hash, lockout, MFA flag | unique email, `token_version` for access-token revocation |
| `organizations` | Tenants | unique slug |
| `organization_members` | User ↔ org with role | unique (user_id, organization_id) |
| `roles`, `permissions`, `role_permissions` | RBAC catalog | seeded, not user-editable |
| `invitations` | Org invites | token hash unique, expiry, accepted_at |
| `assets` | Domains/IPs | unique (org, type, normalized_value) partial on active |
| `asset_verifications` | Challenge evidence | method, token hash, expires_at, verified_at, evidence JSONB, revoked_at |
| `authorization_grants` | Scan authority | asset_id, scope JSONB, issued_by, expires_at, revoked_at |
| `scan_policies` | Org scan limits | organization_id unique, JSONB limits |
| `scans` | Scan runs | asset_id, status, requested_modules JSONB, scheduled_for |
| `scan_jobs` | Per-module jobs | scan_id, module, status, attempts |
| `scan_results` | Raw normalized output | job_id, module, result JSONB |
| `vulnerabilities` | Finding definitions | rule_id, severity, cvss nullable, cwe nullable, dedup_hash unique (org, asset, rule, evidence) |
| `vulnerability_occurrences` | Finding seen in a scan | vulnerability_id, scan_id, first_seen, last_seen |
| `remediation_actions` | Workflow | vulnerability_id, status, assigned_to, note |
| `reports` | Generated artifacts | type, status, artifact_path, expires_at |
| `monitoring_rules` | Recurring assessments | asset_id, cron, enabled |
| `notifications` | User notifications | organization_id, user_id, read_at |
| `audit_logs` | Immutable security events | actor, action, target, hash, prev_hash |
| `subscriptions` | Plan assignment | organization_id, plan, period_start/end |
| `usage_records` | Metered usage | organization_id, metric, quantity, period |
| `ai_analysis_records` | AI usage/cost | finding_id/scan_id, provider, model, tokens, cost |
| `refresh_tokens` | Rotating sessions | token_hash unique, user_id, expires_at, revoked_at |
| `email_verification_tokens`, `password_reset_tokens` | Single-use flows | token_hash unique, expires_at, used_at |
| `mfa_credentials` | TOTP secrets (encrypted) | user_id unique, confirmed_at |
| `mfa_recovery_codes` | Hashed recovery codes | user_id, code_hash |

## Row-Level Security

Every tenant-owned table gets:

```sql
alter table <table> enable row level security;
create policy tenant_isolation on <table>
  using (
    organization_id = current_setting('app.current_org_id', true)::uuid
    or current_setting('app.is_admin', true) = 'on'
  )
  with check (
    organization_id = current_setting('app.current_org_id', true)::uuid
    or current_setting('app.is_admin', true) = 'on'
  );
```

Application database role has no `BYPASSRLS`. Migration role is separate. SQLAlchemy sets `SET LOCAL app.current_org_id` and `SET LOCAL app.is_admin` at transaction start from a `ContextVar`; values are transaction-scoped and cannot leak through pooling. Tests explicitly verify pool reuse with different tenants.

## Audit immutability

`audit_logs` has triggers that raise on `UPDATE`/`DELETE`. Each row carries a SHA-256 hash over its canonical fields plus `prev_hash`, forming a chain verified by a scheduled task.
