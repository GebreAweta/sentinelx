#!/usr/bin/env bash
# Single entry point for every Compose call. Restarts the rootless Podman API
# socket when it is missing after a host/harness restart, then execs Compose.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"

sentinelx_ensure_socket
sentinelx_detect_compose
exec "${COMPOSE_CMD[@]}" "$@"
