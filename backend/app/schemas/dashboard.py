"""Dashboard aggregates derived from real SQL queries."""

from __future__ import annotations

from datetime import datetime

from app.schemas.common import APIModel


class SeverityCount(APIModel):
    severity: str
    count: int


class OverviewOut(APIModel):
    assets_total: int
    assets_verified: int
    scans_total: int
    scans_running: int
    scans_completed_30d: int
    vulnerabilities_open: int
    vulnerabilities_critical: int
    reports_total: int
    severity_counts: list[SeverityCount]
    generated_at: datetime


class TrendPoint(APIModel):
    day: str
    scans: int
    new_vulnerabilities: int
    resolved_vulnerabilities: int


class TrendsOut(APIModel):
    days: int
    items: list[TrendPoint]
