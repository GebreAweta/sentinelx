"""Shared pagination and response primitives."""

from __future__ import annotations

from typing import Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class APIModel(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid", populate_by_name=True)


class PaginationParams(BaseModel):
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)
    sort: str | None = Field(default=None, max_length=64)


class PageMeta(BaseModel):
    page: int
    page_size: int
    total: int
    has_next: bool


class Page(APIModel, Generic[T]):
    items: list[T]
    meta: PageMeta


class MessageResponse(APIModel):
    message: str


def build_page(items: list[T], *, page: int, page_size: int, total: int) -> Page[T]:
    return Page(
        items=items,
        meta=PageMeta(
            page=page,
            page_size=page_size,
            total=total,
            has_next=(page * page_size) < total,
        ),
    )
