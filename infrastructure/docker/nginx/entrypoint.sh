#!/bin/sh
# Prepare TLS material without ever writing secrets into the image or logs.
set -eu

CERT_SOURCE=/etc/nginx/certs
CERT_RUNTIME=/var/cache/nginx/tls
MODE="${NGINX_TLS_MODE:-auto}"
CN="${NGINX_TLS_SERVER_NAME:-localhost}"

mkdir -p "$CERT_RUNTIME"

install_pair() {
    src_crt="$1"
    src_key="$2"
    [ -s "$src_crt" ] && [ -s "$src_key" ] || return 1
    cp "$src_crt" "$CERT_RUNTIME/tls.crt"
    cp "$src_key" "$CERT_RUNTIME/tls.key"
    chmod 0644 "$CERT_RUNTIME/tls.crt"
    chmod 0600 "$CERT_RUNTIME/tls.key"
    return 0
}

if install_pair "$CERT_SOURCE/tls.crt" "$CERT_SOURCE/tls.key" \
    || install_pair "$CERT_SOURCE/fullchain.pem" "$CERT_SOURCE/privkey.pem" \
    || install_pair "$CERT_SOURCE/cert.pem" "$CERT_SOURCE/key.pem"; then
    : # Operator-supplied certificate installed.
elif [ "$MODE" = "require" ]; then
    echo "FATAL: NGINX_TLS_MODE=require but no certificate pair was mounted in $CERT_SOURCE" >&2
    exit 1
elif [ "$MODE" = "auto" ]; then
    echo "WARNING: no TLS certificate mounted; generating an ephemeral self-signed certificate for CN=$CN" >&2
    echo "WARNING: this certificate is development-only and must never be used in production" >&2
    openssl req -x509 -nodes -newkey rsa:2048 -days 1 \
        -keyout "$CERT_RUNTIME/tls.key" -out "$CERT_RUNTIME/tls.crt" \
        -subj "/CN=$CN" \
        -addext "subjectAltName=DNS:$CN,DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
    chmod 0600 "$CERT_RUNTIME/tls.key"
    chmod 0644 "$CERT_RUNTIME/tls.crt"
else
    echo "FATAL: NGINX_TLS_MODE must be 'auto' or 'require'" >&2
    exit 1
fi

exec nginx -g 'daemon off;'
