# Nginx certificate directory

This directory is mounted read-only into the Nginx container at
`/etc/nginx/certs`. **No certificates or private keys are committed.**

## Development (self-signed)

```bash
./infrastructure/nginx/certs/generate-dev-cert.sh
# Optional overrides:
#   SENTINELX_DEV_CERT_CN=localhost SENTINELX_DEV_CERT_DAYS=1 \
#     ./infrastructure/nginx/certs/generate-dev-cert.sh
```

The script writes `tls.crt` (mode 0644) and `tls.key` (mode 0600). It refuses
to overwrite existing files unless `SENTINELX_DEV_CERT_FORCE=1` is set. Both
files are ignored by the `.gitignore` in this directory. Browsers and HTTP
clients will warn about the self-signed certificate; local test clients must
explicitly disable verification (the root pytest harness does this).

If no certificate is mounted, the Nginx image entrypoint generates an
ephemeral in-container certificate (`NGINX_TLS_MODE=auto`). Restarting the
container changes that certificate.

## Production

Mount real certificates issued by a trusted CA as one of these pairs:

- `tls.crt` + `tls.key`
- `fullchain.pem` + `privkey.pem`
- `cert.pem` + `key.pem`

Set `NGINX_TLS_MODE=require` through a deployment override. With that setting
the container refuses to start rather than silently serving a self-signed
certificate. `docs/DEPLOYMENT.md` covers secret mounting and rotation.

TLS parameters and HSTS settings are documented in
`../conf.d/tls.conf.template` (the `.template` suffix prevents Nginx from
loading it automatically).
