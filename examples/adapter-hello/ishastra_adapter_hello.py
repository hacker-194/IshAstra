from __future__ import annotations

import threading
from typing import Any

from ishastra.core.adapter_base import Adapter, AdapterResult, checked_destination
from ishastra.core.findings import Finding


class HelloAdapter(Adapter):
    id = "ishastra-hello"
    version = "0.1.0"
    asset_types = ("web",)
    protocols = ("http", "https")
    scan_modes = ("connect",)
    enforcement = "none"
    timeout = 30.0

    def assess(
        self,
        target: str,
        *,
        timeout: float,
        cancel: threading.Event,
        context: dict[str, Any] | None = None,
    ) -> AdapterResult:
        dest = checked_destination(target)

        finding = Finding(
            asset=target,
            category="network",
            title="Target reachable via Scope Gate",
            severity="info",
            confidence="high",
            detector=self.id,
            detector_version=self.version,
            evidence=f"{dest.host}:{dest.port} resolved to {dest.ip}",
            location=target,
            description="The target passed the scope gate and destination pinning.",
            verification="observed",
        )

        return AdapterResult(findings=[finding], partial=False)


if __name__ == "__main__":
    from ishastra.security.authorization.scope import ScopeGate, configure

    scope = configure(
        program="Hello Adapter Example",
        authorized_by="Example",
        authorization_ref="EXAMPLE-001",
        include=["127.0.0.1"],
        authorized_networks=["127.0.0.1/32"],
        allowed_ports=[8080],
    )
    result = ScopeGate.validate_outbound("http://127.0.0.1:8080/", scope)
    if not result.allowed:
        raise SystemExit(f"Scope gate denied target: {result.reason}")
    dest = checked_destination("http://127.0.0.1:8080/")
    print(f"Scope gate OK: {dest.ip}:{dest.port}")
