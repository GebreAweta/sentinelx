#!/usr/bin/env bash
# Generate fresh SentinelX secrets into a mode-0600 file. Values are never
# printed to stdout; merge the file into .env manually and delete it afterwards.
set -euo pipefail

output="${SENTINELX_SECRETS_FILE:-.env.secrets}"
if [ "${1:-}" = "--output" ]; then
    [ -n "${2:-}" ] || { echo "ERROR: --output requires a path" >&2; exit 1; }
    output="$2"
fi

command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }
if [ -s "$output" ] && [ "${SENTINELX_SECRETS_FORCE:-0}" != "1" ]; then
    echo "ERROR: $output already exists; set SENTINELX_SECRETS_FORCE=1 to replace it" >&2
    exit 1
fi

umask 077
dir="$(dirname -- "$output")"
mkdir -p -- "$dir"
tmp="$(mktemp "$dir/.secrets.XXXXXX")"
cleanup() { rm -f -- "$tmp"; }
trap cleanup EXIT

hex32()  { openssl rand -hex 32; }
hex24()  { openssl rand -hex 24; }
fernet() { openssl rand 32 | base64 | tr '+/' '-_'; }

{
    printf 'SECRET_KEY=%s\n' "$(hex32)"
    printf 'JWT_SECRET_KEY=%s\n' "$(hex32)"
    printf 'CSRF_SECRET=%s\n' "$(hex32)"
    printf 'REPORT_SIGNING_SECRET=%s\n' "$(hex32)"
    printf 'ENCRYPTION_KEY=%s\n' "$(fernet)"
    printf 'POSTGRES_PASSWORD=%s\n' "$(hex24)"
    printf 'APP_DB_PASSWORD=%s\n' "$(hex24)"
    printf 'GATE_DB_PASSWORD=%s\n' "$(hex24)"
    printf 'REDIS_PASSWORD=%s\n' "$(hex24)"
    printf 'SCANNER_REDIS_PASSWORD=%s\n' "$(hex24)"
    printf 'SCANNER_SERVICE_TOKEN=%s\n' "$(hex24)"
} > "$tmp"

chmod 0600 "$tmp"
mv -f -- "$tmp" "$output"
trap - EXIT

echo "Generated 11 secret values in $output (mode 0600). Values were not printed."
echo "Merge them into .env, update the database/Redis URLs to match, then delete $output."
