#!/usr/bin/env bash
# Create a verified PostgreSQL custom-format backup without printing secrets.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"

ROOT="$(sentinelx_repo_root)"
cd "$ROOT"
umask 077
sentinelx_load_env "$ROOT"
sentinelx_require_vars POSTGRES_USER POSTGRES_DB
sentinelx_ensure_socket
sentinelx_detect_compose
sentinelx_compose_files

mkdir -p backups
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
tmp="backups/.sentinelx-${POSTGRES_DB}-${stamp}.dump"
final="backups/sentinelx-${POSTGRES_DB}-${stamp}.dump"
cleanup() { rm -f -- "$tmp"; }
trap cleanup EXIT

echo "Creating backup of database '$POSTGRES_DB'..."
if ! "${COMPOSE_CMD[@]}" "${COMPOSE_FILES[@]}" exec -T postgres \
    pg_dump --format=custom --compress=6 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" > "$tmp"; then
    echo "ERROR: pg_dump failed; no backup was retained" >&2
    exit 1
fi
[ -s "$tmp" ] || { echo "ERROR: pg_dump produced an empty file" >&2; exit 1; }

if ! "${COMPOSE_CMD[@]}" "${COMPOSE_FILES[@]}" exec -T postgres pg_restore --list < "$tmp" >/dev/null; then
    echo "ERROR: backup failed its integrity check; no backup was retained" >&2
    exit 1
fi

mv -- "$tmp" "$final"
trap - EXIT

if [ -n "${BACKUP_RETENTION_DAYS:-}" ]; then
    find backups -maxdepth 1 -type f -name 'sentinelx-*.dump' -mtime "+${BACKUP_RETENTION_DAYS}" -delete
fi

echo "Backup ready: $final"
