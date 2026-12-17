"""Local artifact storage with organization-scoped paths."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import Protocol

from app.config import settings
from app.errors import NotFoundError, ValidationError


class ArtifactStore(Protocol):
    def save(self, organization_id: uuid.UUID, name: str, content: bytes) -> str: ...

    def read(self, organization_id: uuid.UUID, path: str) -> bytes: ...

    def delete(self, organization_id: uuid.UUID, path: str) -> None: ...


class LocalArtifactStore:
    def __init__(self, root: Path | None = None) -> None:
        self.root = (root or settings.resolved_artifact_root).resolve()

    def _org_dir(self, organization_id: uuid.UUID) -> Path:
        return self.root / str(organization_id)

    def save(self, organization_id: uuid.UUID, name: str, content: bytes) -> str:
        safe_name = Path(name).name
        if not safe_name or safe_name in {".", ".."} or "/" in safe_name or "\\" in safe_name:
            raise ValidationError("Invalid artifact name")
        org_dir = self._org_dir(organization_id)
        org_dir.mkdir(parents=True, exist_ok=True)
        target = org_dir / f"{uuid.uuid4().hex[:12]}-{safe_name}"
        target.write_bytes(content)
        return str(target.relative_to(self.root))

    def _resolve(self, organization_id: uuid.UUID, path: str) -> Path:
        relative = Path(path)
        if relative.is_absolute() or relative.anchor or ".." in relative.parts or "\\" in path:
            raise NotFoundError("Artifact not found")
        candidate = (self.root / relative).resolve()
        org_dir = self._org_dir(organization_id).resolve()
        if org_dir not in candidate.parents:
            raise NotFoundError("Artifact not found")
        return candidate

    def read(self, organization_id: uuid.UUID, path: str) -> bytes:
        target = self._resolve(organization_id, path)
        try:
            return target.read_bytes()
        except OSError as exc:
            raise NotFoundError("Artifact not found") from exc

    def delete(self, organization_id: uuid.UUID, path: str) -> None:
        target = self._resolve(organization_id, path)
        try:
            target.unlink()
        except FileNotFoundError:
            return

    @staticmethod
    def checksum(content: bytes) -> str:
        return hashlib.sha256(content).hexdigest()


def get_artifact_store() -> LocalArtifactStore:
    return LocalArtifactStore()
