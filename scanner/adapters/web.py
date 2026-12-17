"""Optional passive OWASP ZAP baseline; disabled by default, never fabricated."""

from __future__ import annotations

from typing import Any

from scanner import config
from scanner.adapters.base import BaseAdapter, ScanContext
from scanner.egress.errors import EgressError

_RISK_SEVERITY = {
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFORMATIONAL",
}
_RISK_NUMERIC = {"0": "INFORMATIONAL", "1": "LOW", "2": "MEDIUM", "3": "HIGH"}


class WebAdapter(BaseAdapter):
    name = "web"

    def run(self, context: ScanContext) -> dict[str, Any]:
        context.require_authorized()
        if not context.policy.zap_enabled or not config.zap_globally_enabled():
            return self._skipped(
                "OWASP ZAP passive scanning is disabled (ZAP_ENABLED=false or policy.zap_enabled=false); "
                "no web findings were produced."
            )
        try:
            result = context.client.zap_alerts(context.target.value)
        except EgressError as exc:
            return self._error(exc.safe_message(), exc.code)
        if result.get("skipped"):
            return self._skipped(str(result.get("reason", "OWASP ZAP is unavailable")))

        alerts = result.get("alerts", [])
        if not isinstance(alerts, list):
            return self._error("Malformed ZAP response")
        findings: list[dict[str, Any]] = []
        for alert in alerts[:50]:
            if not isinstance(alert, dict):
                continue
            risk = str(alert.get("risk", "")).strip().lower()
            severity = _RISK_NUMERIC.get(risk, _RISK_SEVERITY.get(risk, "INFORMATIONAL"))
            rule = re_rule(str(alert.get("name", "ZAP alert")))
            cwe = str(alert.get("cweid", "")).strip()
            findings.append(
                self.find(
                    rule,
                    "OWASP ZAP passive alert: " + str(alert.get("name", "Alert"))[:120],
                    str(alert.get("description", "A passive ZAP alert was recorded."))[:2000],
                    severity,
                    "potential",
                    {
                        "source": "zap_passive_alerts",
                        "url": str(alert.get("url", ""))[:512],
                        "risk": risk[:32],
                        "confidence_from_zap": str(alert.get("confidence", ""))[:32],
                    },
                    str(alert.get("solution", "Review the alert and apply the recommended mitigation."))[:2000],
                    cwe=f"CWE-{int(cwe)}" if cwe.isdigit() and 1 <= int(cwe) <= 999999 else None,
                )
            )
        return self._result(
            "ok",
            {"target": context.target.value, "source": "zap_passive", "alert_count": len(alerts)},
            findings,
        )


def re_rule(name: str) -> str:
    """Convert a ZAP alert title into a stable rule identifier."""
    cleaned = "".join(ch.upper() if ch.isalnum() else "_" for ch in name)[:56]
    cleaned = "_".join(part for part in cleaned.split("_") if part)
    if not cleaned or not cleaned[0].isalpha():
        cleaned = "ZAP_" + cleaned
    return cleaned[:64]
