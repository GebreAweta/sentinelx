#!/usr/bin/env bash
# Restore a SentinelX PostgreSQL backup. Non-interactive by design: an explicit
# acknowledgement is required because this operation overwrites live data.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"

assume_yes="${SENTINELX_ASSUME_YES:-0}"
if [ "${1:-}" = "--yes" ]; then
    assume_yes=1
    shift
fi
[ "$assume_yes" = "1" ] || {
    echo "ERROR: restore is destructive; pass --yes or set SENTINELX_ASSUME_YES=1" >&2
    exit 1
}

backup_file="${1:-${SENTINELX_BACKUP_FILE:-}}"
[ -n "$backup_file" ] || { echo "ERROR: provide a backup file path or set SENTINELX_BACKUP_FILE" >&2; exit 1; }
[ -f "$backup_file" ] && [ -r "$backup_file" ] && [ -s "$backup_file" ] || {
    echo "ERROR: backup file is missing, unreadable, or empty" >&2
    exit 1
}

ROOT="$(sentinelx_repo_root)"
cd "$ROOT"
sentinelx_load_env "$ROOT"
sentinelx_require_vars POSTGRES_USER POSTGRES_DB
sentinelx_ensure_socket
sentinelx_detect_compose
sentinelx_compose_files

services=(nginx frontend backend celery-worker celery-beat authorization-gate scanner-worker egress-proxy)
echo "Stopping application writers before restore..."
"${COMPOSE_CMD[@]}" "${COMPOSE_FILES[@]}" stop "${services[@]}" >/dev/null 2>&1 || true

echo "Restoring from $backup_file..."
if ! "${COMPOSE_CMD[@]}" "${COMPOSE_FILES[@]}" exec -T postgres \
    pg_restore --clean --if-exists --exit-on-error \
    --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" < "$backup_file"; then
    echo "ERROR: pg_restore failed. Application services remain stopped; investigate before restarting." >&2
    exit 1
fi

if [ "${SENTINELX_RESTORE_RESTART:-1}" = "1" ]; then
    echo "Restarting application services..."
    "${COMPOSE_CMD[@]}" "${COMPOSE_FILES[@]}" up -d "${services[@]}" >/dev/null
fi

echo "Restore complete. Verify /ready and run scripts/verify.sh before accepting traffic."
