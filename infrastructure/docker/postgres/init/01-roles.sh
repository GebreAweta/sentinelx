#!/usr/bin/env bash
# Create least-privilege application roles on a fresh SentinelX database.
# Executed by the postgres:16 entrypoint from /docker-entrypoint-initdb.d.
# Safe to re-run; passwords are read from the environment by psql \getenv and
# are never echoed by this script.
# Run in a subshell: the postgres entrypoint sources *.sh, so shell options
# must not leak into the rest of container initialization.
(
set -euo pipefail

: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${APP_DB_PASSWORD:?APP_DB_PASSWORD is required}"
: "${GATE_DB_PASSWORD:?GATE_DB_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
\getenv migration_role POSTGRES_USER
\getenv target_db POSTGRES_DB
\getenv app_password APP_DB_PASSWORD
\getenv gate_password GATE_DB_PASSWORD

DO \$\$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sentinelx_app') THEN
        CREATE ROLE sentinelx_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sentinelx_gate') THEN
        CREATE ROLE sentinelx_gate LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
END
\$\$;

-- Re-assert attributes and rotate passwords on every run (no privilege drift).
ALTER ROLE sentinelx_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS CONNECTION LIMIT 50 PASSWORD :'app_password';
ALTER ROLE sentinelx_gate WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS CONNECTION LIMIT 10 PASSWORD :'gate_password';

-- Defense in depth: the gate cannot mutate data even if application code is compromised.
ALTER ROLE sentinelx_gate SET default_transaction_read_only = on;

REVOKE ALL ON DATABASE :"target_db" FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE :"target_db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"target_db" TO sentinelx_app, sentinelx_gate;

-- The migration owner keeps DDL rights; application roles only get DML/SELECT.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sentinelx_app, sentinelx_gate;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sentinelx_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sentinelx_app;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO sentinelx_gate;

ALTER DEFAULT PRIVILEGES FOR ROLE :"migration_role" IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sentinelx_app;
ALTER DEFAULT PRIVILEGES FOR ROLE :"migration_role" IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO sentinelx_app;
ALTER DEFAULT PRIVILEGES FOR ROLE :"migration_role" IN SCHEMA public
    GRANT SELECT ON TABLES TO sentinelx_gate;
EOSQL
)
