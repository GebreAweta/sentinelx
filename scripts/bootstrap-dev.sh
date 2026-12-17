#!/usr/bin/env bash
# Non-interactive development bootstrap: env, stack, migrations, initial data.
# All application data is created through the HTTP API; no direct DB writes.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"

ROOT="$(sentinelx_repo_root)"
cd "$ROOT"
umask 077

if [ ! -f .env ]; then
    cp .env.example .env
    echo "Created .env from .env.example. Replace every CHANGE_ME value, then re-run this script."
    exit 1
fi

sentinelx_load_env "$ROOT"
sentinelx_require_vars \
    SECRET_KEY JWT_SECRET_KEY ENCRYPTION_KEY CSRF_SECRET REPORT_SIGNING_SECRET \
    POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD APP_DB_PASSWORD GATE_DB_PASSWORD \
    DATABASE_URL MIGRATION_DATABASE_URL GATE_DATABASE_URL \
    REDIS_PASSWORD SCANNER_REDIS_PASSWORD REDIS_URL SCANNER_REDIS_URL \
    CELERY_BROKER_URL CELERY_RESULT_BACKEND SCANNER_RESULT_BACKEND \
    SCANNER_SERVICE_TOKEN FRONTEND_ORIGIN BACKEND_ORIGIN

command -v make >/dev/null 2>&1 || { echo "ERROR: make is required" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "ERROR: curl is required" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required" >&2; exit 1; }

base_url="${SENTINELX_BASE_URL:-http://127.0.0.1:8080}"
health_path="${SENTINELX_HEALTH_PATH:-/api/health}"
timeout="${SENTINELX_BOOTSTRAP_TIMEOUT:-180}"
body_file="$(mktemp)"
request_file="$(mktemp)"
trap 'rm -f -- "$body_file" "$request_file"' EXIT

echo "Starting development stack..."
make dev-up

echo "Applying migrations..."
make migrate

echo "Waiting for the edge API at $base_url..."
deadline=$((SECONDS + timeout))
ready=0
while [ "$SECONDS" -lt "$deadline" ]; do
    code="$(sentinelx_curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "${base_url%/}${health_path}" 2>/dev/null || true)"
    case "$code" in
        2*|3*|4*) ready=1; break ;;
    esac
    sleep 2
done
if [ "$ready" -ne 1 ]; then
    echo "ERROR: edge API did not become reachable within ${timeout}s at $base_url" >&2
    exit 1
fi

if [ -z "${BOOTSTRAP_ADMIN_EMAIL:-}" ] || [ -z "${BOOTSTRAP_ADMIN_PASSWORD:-}" ]; then
    echo "Initial account creation skipped: set BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD to create the first organization owner via the API."
    exit 0
fi
[[ "$BOOTSTRAP_ADMIN_EMAIL" != *CHANGE_ME* ]] || { echo "ERROR: BOOTSTRAP_ADMIN_EMAIL contains a placeholder" >&2; exit 1; }
[[ "$BOOTSTRAP_ADMIN_PASSWORD" != *CHANGE_ME* ]] || { echo "ERROR: BOOTSTRAP_ADMIN_PASSWORD contains a placeholder" >&2; exit 1; }

payload="$(BOOTSTRAP_ADMIN_EMAIL="$BOOTSTRAP_ADMIN_EMAIL" \
    BOOTSTRAP_ADMIN_PASSWORD="$BOOTSTRAP_ADMIN_PASSWORD" \
    BOOTSTRAP_ADMIN_FULL_NAME="${BOOTSTRAP_ADMIN_FULL_NAME:-Bootstrap Owner}" \
    BOOTSTRAP_ADMIN_ORG="${BOOTSTRAP_ADMIN_ORG:-Default Organization}" \
    python3 -c 'import json, os; print(json.dumps({"email": os.environ["BOOTSTRAP_ADMIN_EMAIL"], "password": os.environ["BOOTSTRAP_ADMIN_PASSWORD"], "full_name": os.environ["BOOTSTRAP_ADMIN_FULL_NAME"], "organization_name": os.environ["BOOTSTRAP_ADMIN_ORG"]}, separators=(",", ":")))' 2>/dev/null || true)"
if [ -z "$payload" ]; then
    echo "ERROR: failed to build the registration request" >&2
    exit 1
fi
# Read JSON from a mode-0600 file so the password never appears in argv.
printf '%s' "$payload" > "$request_file"

code="$(sentinelx_curl -sS -o "$body_file" -w '%{http_code}' --max-time 20 \
    -X POST -H 'Content-Type: application/json' --data-binary "@$request_file" \
    --cookie-jar /dev/null "${base_url%/}/api/v1/auth/register" 2>/dev/null || true)"
case "$code" in
    200|201) echo "Initial owner account created via POST /api/v1/auth/register." ;;
    409) echo "Initial owner account already exists; no changes made." ;;
    *) echo "ERROR: account creation via API failed with HTTP ${code:-000}" >&2; exit 1 ;;
esac

echo "Bootstrap complete. Create all further data through the UI or API."
