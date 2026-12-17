"""Worker-side client: adapters only ever talk to the egress proxy."""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import suppress
from typing import Any

import httpx

from scanner import config
from scanner.egress.errors import EgressError
from scanner.policies import Policy, policy_to_dict


class EgressClient:
    def __init__(
        self,
        token: str,
        policy: Policy,
        *,
        base_url: str | None = None,
        http_client: Any | None = None,
        metrics: dict[str, int] | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.token = token
        self.policy = policy
        self.base_url = (base_url or config.proxy_url()).rstrip("/")
        self._client = http_client
        self.metrics = metrics if metrics is not None else {"requests": 0, "bytes": 0}
        self.timeout = timeout

    def _http(self) -> Any:
        return self._client if self._client is not None else httpx.Client(timeout=self.timeout, trust_env=False)

    def _post(self, endpoint: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        body = dict(payload)
        body["token"] = self.token
        body["policy"] = policy_to_dict(self.policy)
        client = self._http()
        try:
            response = client.post(
                f"{self.base_url}{endpoint}",
                json=body,
                timeout=self.timeout,
            )
            status = int(getattr(response, "status_code", 0))
            try:
                data = response.json()
            except ValueError as exc:
                raise EgressError("Proxy returned invalid JSON", code="PROXY_ERROR", status=502) from exc
        except EgressError:
            raise
        except Exception as exc:
            raise EgressError("Egress proxy is unavailable", code="PROXY_UNAVAILABLE", status=503) from exc
        finally:
            close = getattr(client, "close", None)
            if close is not None and self._client is None:
                # Best-effort cleanup; a failed close must not mask the proxy response.
                with suppress(Exception):
                    close()

        if status == 503 and isinstance(data, dict) and data.get("skipped") is True:
            # HTTP 503 is reserved for an explicitly disabled optional service.
            return {"skipped": True, "reason": str(data.get("reason", "Unavailable"))[:500]}
        if status >= 400:
            code = "EGRESS_DENIED"
            message = "Egress proxy refused the request"
            if isinstance(data, dict) and isinstance(data.get("error"), dict):
                code = str(data["error"].get("code", code))[:64]
                message = str(data["error"].get("message", message))[:200]
            raise EgressError(message, code=code, status=status)
        if not isinstance(data, dict):
            raise EgressError("Proxy returned invalid JSON", code="PROXY_ERROR", status=502)
        return data

    def fetch(
        self,
        host: str,
        *,
        path: str = "/",
        scheme: str = "https",
        method: str = "GET",
    ) -> dict[str, Any]:
        result = self._post(
            "/fetch",
            {"target": host, "path": path, "scheme": scheme, "method": method, "headers": {}},
        )
        if "skipped" not in result:
            self.metrics["requests"] += int(result.get("requests", 1))
            self.metrics["bytes"] += int(result.get("bytes", 0))
        return result

    def query_dns(self, target_host: str, names: list[str], types: list[str]) -> dict[str, Any]:
        result = self._post("/dns", {"target": target_host, "names": names, "types": types})
        if "skipped" not in result:
            self.metrics["requests"] += int(result.get("requests", len(names) * len(types)))
        return result

    def probe_tls(self, host: str, port: int = 443) -> dict[str, Any]:
        result = self._post("/tls", {"target": host, "port": port})
        if "skipped" not in result:
            self.metrics["requests"] += 1
        return result

    def nmap(self, host: str) -> dict[str, Any]:
        result = self._post("/nmap", {"target": host})
        if "skipped" not in result:
            self.metrics["requests"] += 1
        return result

    def zap_alerts(self, host: str) -> dict[str, Any]:
        result = self._post("/zap", {"target": host})
        if "skipped" not in result:
            self.metrics["requests"] += 1
        return result
