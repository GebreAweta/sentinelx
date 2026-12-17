# SentinelX edge proxy image.
#
# The image never contains certificates or secrets. At startup the entrypoint
# copies mounted certificates into a writable runtime directory, or generates a
# short-lived self-signed development certificate when NGINX_TLS_MODE=auto.
# Production must mount real certificates and set NGINX_TLS_MODE=require.

FROM docker.io/library/nginx:1.27-alpine

LABEL org.opencontainers.image.title="SentinelX edge proxy" \
      org.opencontainers.image.description="TLS-terminating reverse proxy for the SentinelX BFF"

ENV NGINX_TLS_MODE=auto \
    NGINX_TLS_SERVER_NAME=localhost

RUN apk add --no-cache openssl \
    && rm -f /etc/nginx/conf.d/default.conf \
    && mkdir -p /etc/nginx/certs /etc/nginx/sentinelx /var/cache/nginx/tls \
    && chown -R nginx:nginx /var/cache/nginx

# Includes shipped with the image. The compose mount at /etc/nginx/conf.d
# supplies site configuration; these includes are not part of that mount.
COPY proxy-frontend.conf /etc/nginx/sentinelx/proxy-frontend.conf
COPY proxy-backend.conf /etc/nginx/sentinelx/proxy-backend.conf
COPY security-headers.conf /etc/nginx/sentinelx/security-headers.conf
COPY hsts.conf /etc/nginx/sentinelx/hsts.conf
COPY locations.conf /etc/nginx/sentinelx/locations.conf
COPY entrypoint.sh /usr/local/bin/sentinelx-nginx-entrypoint

RUN chmod 0755 /usr/local/bin/sentinelx-nginx-entrypoint

EXPOSE 80 443
STOPSIGNAL SIGQUIT

ENTRYPOINT ["/usr/local/bin/sentinelx-nginx-entrypoint"]
