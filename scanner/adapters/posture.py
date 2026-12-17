"""Deterministic posture score derived only from observed findings."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from scanner.adapters.base import BaseAdapter, ScanContext
from scanner.normalization.findings import SEVERITIES, SEVERITY_WEIGHTS


class PostureAdapter(BaseAdapter):
    name = "posture"

    def run(self, context: ScanContext) -> dict[str, Any]:
        context.require_authorized()
        module_results = context.cache.get("module_results", [])
        if not isinstance(module_results, list):
            module_results = []
        distribution = {severity: 0 for severity in SEVERITIES}
        total = 0
        by_module: dict[str, int] = {}
        for module_result in module_results:
            if not isinstance(module_result, Mapping) or module_result.get("module") == self.name:
                continue
            findings = module_result.get("findings", [])
            if not isinstance(findings, list):
                continue
            for finding in findings:
                if not isinstance(finding, Mapping):
                    continue
                severity = finding.get("severity")
                if severity in distribution:
                    distribution[str(severity)] += 1
                    total += 1
                    by_module[str(module_result.get("module", "unknown"))] = (
                        by_module.get(str(module_result.get("module", "unknown")), 0) + 1
                    )
        penalty = sum(SEVERITY_WEIGHTS[severity] * count for severity, count in distribution.items())
        score = max(0, 100 - penalty)
        data = {
            "score": score,
            "risk_distribution": distribution,
            "finding_count": total,
            "findings_by_module": by_module,
            "method": "deterministic_weighted_sum",
        }
        return self._result("ok", data, [])
