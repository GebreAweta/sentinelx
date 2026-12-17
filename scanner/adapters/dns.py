"""Passive DNS record inspection, limited to the exact authorized name."""

from __future__ import annotations

from typing import Any

from scanner.adapters.base import BaseAdapter, ScanContext
from scanner.egress.errors import EgressError

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CAA", "DNSKEY", "DS")


class DnsAdapter(BaseAdapter):
    name = "dns"

    def run(self, context: ScanContext) -> dict[str, Any]:
        context.require_authorized()
        host = context.target.value
        names = [host]
        if context.target.type == "domain" and host.count(".") == 1:
            names.append(f"_dmarc.{host}")

        try:
            response = context.client.query_dns(host, names, list(RECORD_TYPES))
        except EgressError as exc:
            return self._error(exc.safe_message(), exc.code)

        records = response.get("records", [])
        if not isinstance(records, list):
            return self._error("Malformed DNS response")
        grouped: dict[str, list[str]] = {}
        statuses: dict[str, str] = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            key = f"{record.get('name', '')} {record.get('type', '')}".strip()
            answers = record.get("answers", [])
            grouped[key] = [str(item)[:512] for item in answers][:32] if isinstance(answers, list) else []
            statuses[key] = str(record.get("status", "UNKNOWN"))[:32]

        txt_values = [
            value.strip().strip('"')
            for key, values in grouped.items()
            if key.endswith(" TXT")
            for value in values
        ]
        lowered = [value.lower() for value in txt_values]
        has_spf = any(value.startswith("v=spf1") for value in lowered)
        has_dmarc = any(value.startswith("v=dmarc1") for value in lowered)
        has_mx = any(values for key, values in grouped.items() if key.endswith(" MX"))
        has_ns = any(values for key, values in grouped.items() if key.endswith(" NS"))
        has_caa = any(values for key, values in grouped.items() if key.endswith(" CAA"))
        has_dnssec = any(values for key, values in grouped.items() if key.endswith((" DNSKEY", " DS")))

        findings: list[dict[str, Any]] = []
        if not has_dmarc and f"_dmarc.{host}" in names:
            findings.append(
                self.find(
                    "DNS_NO_DMARC",
                    "DMARC record missing",
                    "No DMARC policy was found for the authorized domain.",
                    "MEDIUM",
                    "confirmed",
                    {"name": f"_dmarc.{host}", "status": statuses.get(f"_dmarc.{host} TXT", "NODATA")},
                    "Publish a DMARC record and monitor alignment reports.",
                )
            )
        if not has_spf:
            findings.append(
                self.find(
                    "DNS_NO_SPF",
                    "SPF record missing",
                    "No SPF policy was found in the authorized domain's TXT records.",
                    "MEDIUM",
                    "confirmed",
                    {"name": host, "type": "TXT"},
                    "Publish a single SPF TXT record describing authorized mail senders.",
                )
            )
        if not has_mx:
            findings.append(
                self.find(
                    "DNS_NO_MX",
                    "No MX records found",
                    "The authorized domain has no visible MX records.",
                    "LOW",
                    "potential",
                    {"name": host, "type": "MX"},
                    "Confirm whether the domain is expected to receive mail.",
                )
            )
        if not has_caa:
            findings.append(
                self.find(
                    "DNS_NO_CAA",
                    "CAA records not observed",
                    "No certification authority authorization records were observed.",
                    "LOW",
                    "potential",
                    {"name": host, "type": "CAA"},
                    "Consider publishing CAA records restricting permitted certificate issuers.",
                )
            )
        if not has_dnssec:
            findings.append(
                self.find(
                    "DNS_DNSSEC_NOT_OBSERVED",
                    "DNSSEC not observed",
                    "No DNSKEY or DS records were returned for the authorized name.",
                    "LOW",
                    "potential",
                    {"name": host, "types": ["DNSKEY", "DS"]},
                    "Evaluate DNSSEC signing and validation for the zone.",
                )
            )
        if not has_ns:
            findings.append(
                self.find(
                    "DNS_NO_NS",
                    "No NS records found",
                    "No NS records were returned for the authorized name.",
                    "LOW",
                    "potential",
                    {"name": host, "type": "NS"},
                    "Verify the domain's delegation configuration.",
                )
            )

        data = {
            "target": host,
            "records": records,
            "summary": {
                "spf": has_spf,
                "dmarc": has_dmarc,
                "mx": has_mx,
                "ns": has_ns,
                "caa": has_caa,
                "dnssec": has_dnssec,
            },
            "requests": int(response.get("requests", len(records))),
        }
        return self._result("ok", data, findings)
