"""Passive technology fingerprinting from response headers and body markers."""

from __future__ import annotations

import re
from typing import Any

from scanner.adapters.base import BaseAdapter, ScanContext
from scanner.egress.errors import EgressError

_SIGNATURES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("nginx", re.compile(r"nginx", re.IGNORECASE), "header:server"),
    ("apache", re.compile(r"apache", re.IGNORECASE), "header:server"),
    ("iis", re.compile(r"\bIIS\b", re.IGNORECASE), "header:server"),
    ("php", re.compile(r"PHP", re.IGNORECASE), "header:x-powered-by"),
    ("wordpress", re.compile(r"/wp-content/|wp-json", re.IGNORECASE), "body"),
    ("drupal", re.compile(r"drupal|/sites/default/", re.IGNORECASE), "body"),
    ("joomla", re.compile(r"/media/jui/|joomla", re.IGNORECASE), "body"),
    ("django", re.compile(r"csrftoken|__django", re.IGNORECASE), "body"),
    ("rails", re.compile(r"_rails_session|rails", re.IGNORECASE), "body"),
    ("next.js", re.compile(r"__NEXT_DATA__|_next/static", re.IGNORECASE), "body"),
    ("react", re.compile(r"react|data-reactroot", re.IGNORECASE), "body"),
)


class TechAdapter(BaseAdapter):
    name = "tech"

    def run(self, context: ScanContext) -> dict[str, Any]:
        context.require_authorized()
        response = context.cache.get("http_root_https")
        if not isinstance(response, dict):
            try:
                response = context.client.fetch(context.target.value, path="/", scheme="https")
            except EgressError as exc:
                return self._error(exc.safe_message(), exc.code)
        if response.get("skipped"):
            return self._skipped(str(response.get("reason", "HTTP response unavailable")))

        headers = {str(key).lower(): str(value) for key, value in response.get("headers", {}).items()}
        body = str(response.get("body", ""))[:50_000]
        detected: list[dict[str, str]] = []
        for name, pattern, source in _SIGNATURES:
            sample = ""
            if source.startswith("header:"):
                sample = headers.get(source.split(":", 1)[1], "")
            elif source == "body":
                sample = body
            if pattern.search(sample):
                detected.append({"name": name, "source": source, "confidence": "potential"})
                if len(detected) >= 12:
                    break

        findings: list[dict[str, Any]] = []
        if detected:
            findings.append(
                self.find(
                    "TECH_STACK_OBSERVED",
                    "Web technologies observed",
                    "Passive response markers indicate one or more web technologies.",
                    "INFORMATIONAL",
                    "potential",
                    {"technologies": detected},
                    "Keep observed components patched and remove unnecessary version disclosure.",
                )
            )
        return self._result(
            "ok",
            {"target": context.target.value, "technologies": detected, "requests": 0 if context.cache.get("http_root_https") else 1},
            findings,
        )
