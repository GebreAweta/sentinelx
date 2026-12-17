"""Base repository helpers: every tenant read is membership-derived and RLS-backed."""

from __future__ import annotations

import uuid
from typing import Any, TypeVar

from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from app.errors import NotFoundError
from app.models.base import Base

ModelT = TypeVar("ModelT", bound=Base)


class TenantRepository:
    """Repository for an organization-owned table.

    ``organization_id`` always comes from the authenticated membership in the
    request dependency. RLS remains active as a second enforcement layer.
    """

    model: type[Any]

    def __init__(self, session: Session, organization_id: uuid.UUID) -> None:
        self.session = session
        self.organization_id = organization_id

    def scoped(self, statement: Select[tuple[Any]]) -> Select[tuple[Any]]:
        return statement.where(self.model.organization_id == self.organization_id)

    def select(self) -> Select[tuple[Any]]:
        statement = select(self.model).where(self.model.organization_id == self.organization_id)
        if hasattr(self.model, "deleted_at"):
            statement = statement.where(self.model.deleted_at.is_(None))
        return statement

    def get(self, entity_id: uuid.UUID) -> Any:
        statement = self.select().where(self.model.id == entity_id)
        entity = self.session.execute(statement).scalar_one_or_none()
        if entity is None:
            raise NotFoundError(f"{self.model.__tablename__} not found")
        return entity

    def find(self, entity_id: uuid.UUID) -> Any | None:
        return self.session.execute(self.select().where(self.model.id == entity_id)).scalar_one_or_none()

    def list(self, statement: Select[tuple[Any]], *, offset: int, limit: int) -> tuple[list[Any], int]:
        total = int(self.session.execute(select(func_count()).select_from(statement.subquery())).scalar_one())
        rows = list(self.session.execute(statement.offset(offset).limit(limit)).scalars().all())
        return rows, total


def func_count() -> Any:
    from sqlalchemy import func

    return func.count()
