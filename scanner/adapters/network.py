"""Bounded service discovery using a fixed Nmap profile.

No scripts, no version-intensity tuning, no host discovery tricks, no shell,
and no user-controlled arguments. Only canonical public IP literals reach the
executable, and only after the egress proxy has re-resolved and pinned them.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Iterable
from typing import Any

from scanner import config
from scanner.adapters.base import BaseAdapter, ScanContext
from scanner.egress import dns_guard
from scanner.egress.errors import EgressError

NMAP_EXECUTABLE = "/usr/bin/nmap"
NMAP_PROFILE = ("-sT", "-Pn", "-T2", "--top-ports", "20", "--version-light")
_PORT_LINE = re.compile(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$")


def run_nmap(
    target_ip: str,
    *,
    ports: Iterable[int] = (),
    timeout: float = config.HARD_NMAP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Execute the fixed, safe profile with an argument array and timeout."""
    pinned = dns_guard.validate_literal_ip(target_ip)
    if pinned != str(target_ip).strip():
        # Only a canonical IP literal may be passed; no hostnames or metadata.
        raise EgressError("Nmap target must be a canonical IP address", code="TARGET_DENIED")

    allowed_ports = frozenset(
        int(port)
        for port in ports
        if isinstance(port, int) and not isinstance(port, bool) and port in config.SAFE_PORTS
    )
    bounded_timeout = max(1.0, min(float(timeout), config.HARD_NMAP_TIMEOUT_SECONDS))
    command = [NMAP_EXECUTABLE, *NMAP_PROFILE, pinned]
    try:
        completed = subprocess.run(
            command,
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            timeout=bounded_timeout,
            cwd="/",
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "error", "reason": "Service discovery failed or timed out", "ports": []}
    if completed.returncode != 0:
        return {"status": "error", "reason": "Service discovery failed", "ports": []}

    discovered: list[dict[str, Any]] = []
    for line in completed.stdout.splitlines()[:200]:
        match = _PORT_LINE.fullmatch(line.strip())
        if not match:
            continue
        port = int(match.group(1))
        if match.group(3) != "open" or port not in allowed_ports:
            continue
        discovered.append(
            {
                "port": port,
                "protocol": match.group(2),
                "state": match.group(3),
                "service": match.group(4)[:64],
                "version": (match.group(5) or "").strip()[:200],
            }
        )
        if len(discovered) >= min(config.HARD_PORTS, len(allowed_ports)):
            break
    return {"status": "ok", "target": pinned, "profile": "safe", "ports": discovered}


class NetworkAdapter(BaseAdapter):
    name = "network"

    def run(self, context: ScanContext) -> dict[str, Any]:
        context.require_authorized()
        if context.policy.nmap_profile != "safe":
            return self._skipped("Only the safe Nmap profile is available.")
        try:
            result = context.client.nmap(context.target.value)
        except EgressError as exc:
            return self._error(exc.safe_message(), exc.code)
        if result.get("skipped"):
            return self._skipped(str(result.get("reason", "Service discovery unavailable")))
        if result.get("status") == "error":
            return self._result("ok", {"target": context.target.value, "ports": [], "error": result.get("reason")}, [])

        ports = result.get("ports", [])
        if not isinstance(ports, list):
            return self._error("Malformed service discovery result")
        safe_ports = [item for item in ports if isinstance(item, dict) and item.get("port") in context.policy.ports]
        findings: list[dict[str, Any]] = []
        for item in safe_ports:
            findings.append(
                self.find(
                    "NETWORK_OPEN_PORT",
                    "Approved port is open",
                    "An authorized port accepted a standard TCP connection.",
                    "INFORMATIONAL",
                    "confirmed",
                    {"port": item.get("port"), "service": item.get("service")},
                    "Confirm the service is required and restrict access where possible.",
                )
            )
            if item.get("version"):
                findings.append(
                    self.find(
                        "NETWORK_SERVICE_VERSION_EXPOSED",
                        "Service version disclosed",
                        "A version banner was observed during safe service discovery.",
                        "LOW",
                        "potential",
                        {"port": item.get("port"), "version": str(item.get("version"))[:200]},
                        "Minimize version banners and keep exposed services patched.",
                    )
                )
        data = {
            "target": context.target.value,
            "profile": "safe",
            "ports": safe_ports,
            "requests": 1,
        }
        return self._result("ok", data, findings)
