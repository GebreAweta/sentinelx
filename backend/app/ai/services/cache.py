"""Bounded in-memory cache keyed by prompt version, model, and payload hash."""

from __future__ import annotations

import hashlib
import json
import threading
from collections import OrderedDict
from copy import deepcopy
from typing import Any

from ..safety import sanitize_untrusted_value

MAX_CACHE_ENTRIES = 128


class AnalysisCache:
    """Small thread-safe LRU cache; only successful advisories are stored."""

    def __init__(self, max_entries: int = MAX_CACHE_ENTRIES) -> None:
        if max_entries < 1:
            raise ValueError("Cache size must be positive.")
        self._max_entries = max_entries
        self._entries: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            value = self._entries.get(key)
            if value is None:
                return None
            self._entries.move_to_end(key)
            return deepcopy(value)

    def set(self, key: str, value: dict[str, Any]) -> None:
        with self._lock:
            self._entries[key] = deepcopy(value)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


_CACHE = AnalysisCache()


def cache_key(
    *,
    prompt_version: str,
    model: str,
    payload: dict[str, Any],
    operation: str,
    provider_name: str,
    mode: str | None = None,
) -> str:
    """Hash the canonical, bounded representation of all prompt inputs."""
    material = json.dumps(
        {
            "prompt_version": prompt_version,
            "provider": provider_name,
            "model": model,
            "operation": operation,
            "mode": mode,
            "payload": sanitize_untrusted_value(payload),
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def clear_cache() -> None:
    """Testing/maintenance helper to drop all cached advisories."""
    _CACHE.clear()
