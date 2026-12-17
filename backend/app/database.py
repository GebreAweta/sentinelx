"""SQLAlchemy engine, transaction-scoped tenant context and RLS event wiring.

The application role never has ``BYPASSRLS``. Tenant identity is installed as
transaction-local PostgreSQL configuration on every ``BEGIN``; ``SET LOCAL``
guarantees that values disappear at ``COMMIT``/``ROLLBACK`` and cannot leak
through the connection pool.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token
from typing import Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.event import EventTarget
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings

_org_id_var: ContextVar[str | None] = ContextVar("sentinelx_org_id", default=None)
_is_admin_var: ContextVar[bool] = ContextVar("sentinelx_is_admin", default=False)
_request_id_var: ContextVar[str | None] = ContextVar("sentinelx_request_id", default=None)


def current_org_id() -> uuid.UUID | None:
    value = _org_id_var.get()
    if not value:
        return None
    return uuid.UUID(value)


def current_org_id_raw() -> str:
    return _org_id_var.get() or ""


def is_admin_context() -> bool:
    return _is_admin_var.get()


def request_id() -> str | None:
    return _request_id_var.get()


def set_request_context(*, request_id_value: str | None = None) -> Token[str | None]:
    return _request_id_var.set(request_id_value)


def reset_request_context(token: Token[str | None]) -> None:
    _request_id_var.reset(token)


def set_tenant_context(organization_id: uuid.UUID | str | None, *, is_admin: bool = False) -> tuple[Token[str | None], Token[bool]]:
    """Set the ContextVars used by the next transaction on this task/thread."""
    org_token = _org_id_var.set(str(organization_id) if organization_id else "")
    admin_token = _is_admin_var.set(bool(is_admin))
    return org_token, admin_token


def reset_tenant_context(tokens: tuple[Token[str | None], Token[bool]]) -> None:
    org_token, admin_token = tokens
    # FastAPI may finalize sync generator dependencies in a different worker
    # thread, where Token.reset() is invalid. Fall back to clearing the
    # context rather than leaking a tenant into another request.
    try:
        _is_admin_var.reset(admin_token)
    except ValueError:
        _is_admin_var.set(False)
    try:
        _org_id_var.reset(org_token)
    except ValueError:
        _org_id_var.set("")


@contextmanager
def tenant_context(organization_id: uuid.UUID | str | None, *, is_admin: bool = False) -> Iterator[None]:
    tokens = set_tenant_context(organization_id, is_admin=is_admin)
    try:
        yield
    finally:
        reset_tenant_context(tokens)


def set_session_tenant_context(
    session: Session,
    organization_id: uuid.UUID | str | None,
    *,
    is_admin: bool = False,
) -> None:
    """Re-scope an already-open transaction, e.g. for unauthenticated flows."""
    session.execute(
        text(
            "SELECT set_config('app.current_org_id', :org_id, true), "
            "set_config('app.is_admin', :is_admin, true)"
        ),
        {
            "org_id": str(organization_id) if organization_id else "",
            "is_admin": "on" if is_admin else "off",
        },
    )


def _set_local_context(connection: Connection) -> None:
    """Install transaction-local GUCs read by every RLS policy."""
    connection.exec_driver_sql(
        "SELECT set_config('app.current_org_id', %s, true), set_config('app.is_admin', %s, true)",
        (current_org_id_raw(), "on" if is_admin_context() else "off"),
    )


def _clear_local_context(connection: Connection) -> None:
    """Scrub GUCs inside the closing transaction; ``SET LOCAL`` also expires them."""
    connection.exec_driver_sql(
        "SELECT set_config('app.current_org_id', '', true), set_config('app.is_admin', 'off', true)"
    )


def install_rls_events(target: EventTarget, *, gate: bool = False) -> None:
    """Attach RLS context hooks to an engine (used by app and gate engines)."""

    @event.listens_for(target, "begin")
    def on_begin(connection: Connection) -> None:
        _set_local_context(connection)

    if gate:
        # The gate role is SELECT-only; make accidental writes fail immediately.
        @event.listens_for(target, "before_cursor_execute")
        def reject_writes(
            connection: Connection,
            cursor: Any,
            statement: str,
            parameters: Any,
            context: Any,
            executemany: bool,
        ) -> None:
            head = statement.lstrip().split(None, 1)[0].upper() if statement.strip() else ""
            if head in {"INSERT", "UPDATE", "DELETE", "TRUNCATE", "MERGE"}:
                raise PermissionError("Authorization gate database access is read-only")


def create_engine_from_url(url: str, *, gate: bool = False, pool_size: int | None = None) -> Engine:
    engine = create_engine(
        url,
        pool_pre_ping=True,
        pool_size=pool_size or settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_use_lifo=True,
        future=True,
        isolation_level="READ COMMITTED",
    )
    install_rls_events(engine, gate=gate)
    return engine


engine = create_engine_from_url(settings.database_url)
gate_engine = create_engine_from_url(settings.gate_database_url, gate=True, pool_size=4)

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, class_=Session)


@contextmanager
def session_scope(
    organization_id: uuid.UUID | str | None = None, *, is_admin: bool = False
) -> Iterator[Session]:
    """Transaction boundary that always carries explicit RLS context."""
    with tenant_context(organization_id, is_admin=is_admin), SessionLocal() as session:
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise


def check_database() -> None:
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))


def check_gate_database() -> None:
    with gate_engine.connect() as connection:
        connection.execute(text("SELECT 1"))
