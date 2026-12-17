#!/usr/bin/env bash
# Shared helpers for SentinelX operational scripts. This file is sourced; each
# caller is responsible for `set -euo pipefail`. Never print variable values.

sentinelx_repo_root() {
    cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd
}

sentinelx_podman_socket_path() {
    local runtime_dir="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
    printf '%s/podman/podman.sock' "$runtime_dir"
}

sentinelx_podman_api_ready() {
    local socket="$1"
    [ -S "$socket" ] || return 1
    # Compose talks to the Podman API over this socket; `podman info` does not,
    # so probe the actual HTTP endpoint instead.
    curl -fsS --unix-socket "$socket" http://d/_ping >/dev/null 2>&1
}

sentinelx_uses_podman_cli() {
    # Kali exposes `docker` as a shim that execs podman. A native Docker host
    # must not have DOCKER_HOST redirected to a Podman socket.
    local docker_bin
    docker_bin="$(command -v docker || true)"
    [ -n "$docker_bin" ] || return 0
    head -c 512 "$docker_bin" 2>/dev/null | grep -qi podman
}

sentinelx_ensure_socket() {
    # On this rootless Podman host the socket lives under the user runtime dir,
    # which is cleared on restart. Recreate it on demand instead of asking the
    # operator to start a long-lived service manually.
    sentinelx_uses_podman_cli || return 0
    command -v podman >/dev/null 2>&1 || return 0

    local socket log_file i
    socket="$(sentinelx_podman_socket_path)"
    log_file="${TMPDIR:-/tmp}/sentinelx-podman-service.log"

    if sentinelx_podman_api_ready "$socket"; then
        export DOCKER_HOST="unix://$socket"
        return 0
    fi

    mkdir -p "$(dirname -- "$socket")"
    [ -S "$socket" ] && rm -f -- "$socket"
    setsid -f podman system service --time=0 "unix://$socket" >"$log_file" 2>&1 </dev/null

    for ((i = 0; i < 100; i++)); do
        if sentinelx_podman_api_ready "$socket"; then
            export DOCKER_HOST="unix://$socket"
            return 0
        fi
        sleep 0.1
    done

    echo "ERROR: Podman API socket did not become ready at $socket; see $log_file" >&2
    return 1
}

sentinelx_load_env() {
    local root="$1"
    local env_file="$root/.env"
    if [ ! -f "$env_file" ]; then
        echo "ERROR: $env_file is missing; run bootstrap-dev.sh or copy .env.example first" >&2
        return 1
    fi
    # shellcheck disable=SC1090
    set -a; . "$env_file"; set +a
}

sentinelx_require_vars() {
    local name value
    for name in "$@"; do
        value="${!name:-}"
        if [ -z "$value" ] || [[ "$value" == *CHANGE_ME* ]]; then
            echo "ERROR: required setting '$name' is unset or still contains a CHANGE_ME placeholder" >&2
            return 1
        fi
    done
}

sentinelx_detect_compose() {
    if docker compose version >/dev/null 2>&1; then
        COMPOSE_CMD=(docker compose)
    elif podman compose version >/dev/null 2>&1; then
        COMPOSE_CMD=(podman compose)
    else
        echo "ERROR: neither 'docker compose' nor 'podman compose' is available" >&2
        return 1
    fi
}

sentinelx_compose_files() {
    COMPOSE_FILES=()
    read -r -a COMPOSE_FILES <<< "${SENTINELX_COMPOSE_FILES:--f docker-compose.yml}"
}

sentinelx_curl() {
    # Always bypass ambient HTTP proxies for the local stack.
    curl --noproxy '*' "$@"
}
