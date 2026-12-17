#!/usr/bin/env bash
# Restore the isolated local scan fixture after a host restart. This is only a
# controlled lab target on a private Podman bridge; it is never a public target.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"

cd "$(sentinelx_repo_root)"
./scripts/compose.sh version >/dev/null

NETWORK="sx-scan-fixture"
FIXTURE="sx-fixture"
FIXTURE_IP="198.20.0.10"
FIXTURE_DIR="/tmp/sx-fixture"
EGRESS="sentinelx-dev-egress-proxy-1"

mkdir -p "$FIXTURE_DIR"
if [ ! -f "$FIXTURE_DIR/index.html" ]; then
    printf '<!doctype html><html><body><h1>SentinelX scan fixture</h1></body></html>\n' >"$FIXTURE_DIR/index.html"
fi

if ! podman network exists "$NETWORK" >/dev/null 2>&1; then
    podman network create --subnet 198.20.0.0/24 "$NETWORK" >/dev/null
    echo "Created Podman network $NETWORK (198.20.0.0/24)."
fi

if ! podman container exists "$FIXTURE" >/dev/null 2>&1; then
    podman run -d --name "$FIXTURE" \
        --network "$NETWORK" --ip "$FIXTURE_IP" \
        -v "$FIXTURE_DIR:/srv:ro" \
        python:3.14-slim python -m http.server 80 --directory /srv >/dev/null
    echo "Created scan fixture $FIXTURE at $FIXTURE_IP."
else
    if ! podman inspect "$FIXTURE" --format '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' \
        | grep -qx "$NETWORK"; then
        podman network connect --ip "$FIXTURE_IP" "$NETWORK" "$FIXTURE" >/dev/null
    fi
    podman start "$FIXTURE" >/dev/null
fi

if ! podman container exists "$EGRESS" >/dev/null 2>&1; then
    echo "ERROR: $EGRESS is missing; run 'make dev-up' first." >&2
    exit 1
fi

if ! podman inspect "$EGRESS" --format '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' \
    | grep -qx "$NETWORK"; then
    podman network connect "$NETWORK" "$EGRESS" >/dev/null
fi

for ((i = 0; i < 30; i++)); do
    status="$(podman exec "$EGRESS" python -c \
        "import urllib.request; print('fixture_status=' + str(urllib.request.urlopen('http://$FIXTURE_IP/', timeout=5).status))" \
        2>/dev/null || true)"
    if [ "$status" = "fixture_status=200" ]; then
        echo "Scan fixture ready: egress proxy reached http://$FIXTURE_IP/ (HTTP 200)."
        exit 0
    fi
    sleep 1
done

echo "ERROR: egress proxy could not reach http://$FIXTURE_IP/ within 30s." >&2
exit 1
