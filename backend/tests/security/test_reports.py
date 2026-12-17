"""Report artifacts stay inside the authenticated organization's directory."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from app.errors import NotFoundError
from app.integrations.storage import LocalArtifactStore

pytestmark = [pytest.mark.security]


def test_artifact_store_rejects_cross_organization_and_traversal_paths(tmp_path: Path) -> None:
    store = LocalArtifactStore(tmp_path)
    owner = uuid.uuid4()
    attacker = uuid.uuid4()

    path = store.save(owner, "report.json", b'{"ok":true}')
    assert store.read(owner, path) == b'{"ok":true}'

    with pytest.raises(NotFoundError):
        store.read(attacker, path)
    with pytest.raises(NotFoundError):
        store.read(owner, "../outside.json")
    with pytest.raises(NotFoundError):
        store.read(owner, str(tmp_path / path))
