#!/usr/bin/env bash
# Run only the live-stack tenant-isolation HTTP checks.
# Skips cleanly (with a reason) when no stack is reachable.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"
ROOT="$(sentinelx_repo_root)"
cd "$ROOT"

python_bin="${PYTHON_BIN:-python3}"
command -v "$python_bin" >/dev/null 2>&1 || { echo "ERROR: $python_bin is required" >&2; exit 1; }

echo "Checking tenant isolation against ${SENTINELX_BASE_URL:-http://127.0.0.1:8080} ..."
exec "$python_bin" -m pytest -q tests/integration/test_tenant_isolation.py "$@"
