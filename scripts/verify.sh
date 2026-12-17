#!/usr/bin/env bash
# Thin wrapper around the repository's Make verification targets.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"
ROOT="$(sentinelx_repo_root)"
cd "$ROOT"

command -v make >/dev/null 2>&1 || { echo "ERROR: make is required" >&2; exit 1; }

read -r -a targets <<< "${SENTINELX_VERIFY_TARGETS:-lint typecheck test-backend test-frontend test-security}"
failed=0
for target in "${targets[@]}"; do
    echo "==> make $target"
    if make "$target"; then
        echo "PASS: make $target"
    else
        echo "FAIL: make $target" >&2
        failed=1
        break
    fi
done

if [ "$failed" -eq 0 ] && [ "${SENTINELX_RUN_INTEGRATION:-0}" = "1" ]; then
    echo "==> root HTTP integration tests"
    if python3 -m pytest -q tests; then
        echo "PASS: root HTTP integration tests"
    else
        echo "FAIL: root HTTP integration tests" >&2
        failed=1
    fi
fi

exit "$failed"
