"""Normalization of adapter output into the shared finding/result contract."""

from scanner.normalization.findings import (
    SEVERITIES,
    FindingBuilder,
    contract_error,
    make_finding,
    normalize_findings,
    validate_result,
)

__all__ = [
    "SEVERITIES",
    "FindingBuilder",
    "contract_error",
    "make_finding",
    "normalize_findings",
    "validate_result",
]
