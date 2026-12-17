#!/usr/bin/env bash
# Generate a DEVELOPMENT-ONLY self-signed certificate for local Nginx use.
# Never use the output in production and never commit it.
set -euo pipefail

cert_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cn="${SENTINELX_DEV_CERT_CN:-localhost}"
days="${SENTINELX_DEV_CERT_DAYS:-1}"
crt="$cert_dir/tls.crt"
key="$cert_dir/tls.key"

command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }

if [ -e "$crt" ] || [ -e "$key" ]; then
    if [ "${SENTINELX_DEV_CERT_FORCE:-0}" != "1" ]; then
        echo "ERROR: certificate files already exist; set SENTINELX_DEV_CERT_FORCE=1 to replace them" >&2
        exit 1
    fi
fi

umask 077
tmp_crt="$(mktemp "$cert_dir/.tls.crt.XXXXXX")"
tmp_key="$(mktemp "$cert_dir/.tls.key.XXXXXX")"
cleanup() { rm -f -- "$tmp_crt" "$tmp_key"; }
trap cleanup EXIT

san="DNS:localhost,IP:127.0.0.1"
[ "$cn" = "localhost" ] || san="DNS:$cn,$san"
openssl req -x509 -nodes -newkey rsa:2048 -days "$days" \
    -keyout "$tmp_key" -out "$tmp_crt" \
    -subj "/CN=$cn" \
    -addext "subjectAltName=$san" >/dev/null 2>&1

chmod 0644 "$tmp_crt"
chmod 0600 "$tmp_key"
mv -f -- "$tmp_crt" "$crt"
mv -f -- "$tmp_key" "$key"
trap - EXIT

echo "Generated development-only self-signed certificate (CN=$cn, ${days} day(s))."
echo "Files: $crt, $key. Do not use these in production or commit them."
