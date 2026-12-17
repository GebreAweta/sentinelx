# Database bootstrap

`01-roles.sh` is executed by the `postgres:16` entrypoint on a fresh data
directory. It requires `POSTGRES_USER`, `POSTGRES_DB`, `APP_DB_PASSWORD` and
`GATE_DB_PASSWORD` from the environment and uses `psql -v ON_ERROR_STOP=1`;
any SQL error aborts initialization. Values are read by psql's `\getenv` and
are never echoed.

Created roles:

| Role | Attributes | Grants |
|---|---|---|
| `sentinelx_app` | LOGIN, `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS`, connection limit 50 | CONNECT, USAGE on `public`, SELECT/INSERT/UPDATE/DELETE on current and future tables, USAGE/SELECT on sequences |
| `sentinelx_gate` | Same restrictions, connection limit 10, `default_transaction_read_only=on` | CONNECT, USAGE on `public`, SELECT on current and future tables |

The `POSTGRES_USER` role remains the migration owner and is the only role with
DDL rights. `PUBLIC` loses `CREATE` on `public` and all rights on the database;
CONNECT is granted explicitly. Re-running the script re-asserts all attributes
and rotates the two passwords, so it is safe after a password change (though
the entrypoint only invokes it when initializing a new data directory).

The script runs in a subshell so `set -euo pipefail` does not affect the rest
of the upstream entrypoint when the file is sourced.
