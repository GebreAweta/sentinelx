"""User and membership data access."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.identity import OrganizationMember, User


class UserRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def get_by_id(self, user_id: uuid.UUID) -> User | None:
        return self.session.execute(select(User).where(User.id == user_id)).scalar_one_or_none()

    def get_by_email(self, email: str) -> User | None:
        return self.session.execute(
            select(User).where(func.lower(User.email) == email.strip().lower())
        ).scalar_one_or_none()

    def add(self, user: User) -> User:
        self.session.add(user)
        self.session.flush()
        return user

    def membership(self, user_id: uuid.UUID, organization_id: uuid.UUID) -> OrganizationMember | None:
        return self.session.execute(
            select(OrganizationMember).where(
                OrganizationMember.user_id == user_id,
                OrganizationMember.organization_id == organization_id,
                OrganizationMember.is_active.is_(True),
            )
        ).scalar_one_or_none()

    def active_membership(self, user_id: uuid.UUID) -> OrganizationMember | None:
        return self.session.execute(
            select(OrganizationMember)
            .where(OrganizationMember.user_id == user_id, OrganizationMember.is_active.is_(True))
            .order_by(OrganizationMember.created_at.asc())
        ).scalars().first()

    def list_all(self, *, offset: int, limit: int) -> tuple[list[User], int]:
        total = int(self.session.scalar(select(func.count()).select_from(User)) or 0)
        users = list(
            self.session.scalars(select(User).order_by(User.created_at.desc()).offset(offset).limit(limit)).all()
        )
        return users, total

    def list_organizations_for_user(self, user_id: uuid.UUID) -> list[OrganizationMember]:
        return list(
            self.session.scalars(
                select(OrganizationMember).where(
                    OrganizationMember.user_id == user_id, OrganizationMember.is_active.is_(True)
                )
            ).all()
        )
