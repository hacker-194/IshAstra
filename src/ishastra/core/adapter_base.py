from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from ishastra.core.findings import Finding
from ishastra.core.scope import Destination, get_pinned_destination
from ishastra.core.scope import destination as scope_destination
from ishastra.core.urls import parse_url


def checked_destination(target: str) -> Destination:
    pinned = get_pinned_destination()
    if pinned is not None:
        parsed = parse_url(target)
        if parsed and parsed.hostname and parsed.hostname.lower() == pinned.host:
            return pinned

    denial, reason, destination = scope_destination(target)
    if denial or destination is None:
        raise AdapterError(f"scope refused {target}: {reason or 'destination unavailable'}")
    return destination


class AdapterError(RuntimeError):
    pass


class AdapterTimeout(AdapterError):
    pass


class AdapterCancelled(AdapterError):
    pass


class AdapterNotApplicable(AdapterError):
    pass


@dataclass
class AdapterResult:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    partial: bool = False


class Adapter:
    id: str = ""
    version: str = "0"
    asset_types: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()

    protocols: tuple[str, ...] = ("tcp",)
    scan_modes: tuple[str, ...] = ("connect",)
    enforcement: str = "none"
    timeout: float = 300.0

    def available(self) -> tuple[bool, str]:
        return True, "built in"

    def assess(
        self,
        target: str,
        *,
        timeout: float,
        cancel: threading.Event,
        context: dict[str, Any] | None = None,
    ) -> AdapterResult:
        raise NotImplementedError

    def contract(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "version": self.version,
            "asset_types": list(self.asset_types),
            "protocols": list(self.protocols),
            "scan_modes": list(self.scan_modes),
            "enforcement": self.enforcement,
            "timeout": self.timeout,
            "requires": list(self.requires),
        }

    def info(self) -> dict[str, Any]:
        ok, detail = self.available()
        return {
            "id": self.id,
            "version": self.version,
            "asset_types": list(self.asset_types),
            "requires": list(self.requires),
            "available": ok,
            "detail": detail,
            "contract": self.contract(),
        }

    def net_boundary_state(self) -> str:
        return "none"


VALID_ENFORCEMENT = ("proxy", "firewall", "none")
VALID_PROTOCOLS = ("tcp", "http", "https")
VALID_SCAN_MODES = ("connect", "http")


def validate_contract(adapter: Adapter) -> None:
    contract = adapter.contract()
    if not isinstance(contract["id"], str) or not contract["id"].strip():
        raise ValueError("adapter contract requires a non-empty id")
    if contract["enforcement"] not in VALID_ENFORCEMENT:
        raise ValueError(
            f"adapter {contract['id']!r} declares unknown enforcement {contract['enforcement']!r}"
        )
    unknown_protocols = set(contract["protocols"]) - set(VALID_PROTOCOLS)
    if unknown_protocols:
        raise ValueError(
            f"adapter {contract['id']!r} declares unsupported protocol(s): "
            f"{', '.join(sorted(unknown_protocols))}"
        )
    unknown_modes = set(contract["scan_modes"]) - set(VALID_SCAN_MODES)
    if unknown_modes:
        raise ValueError(
            f"adapter {contract['id']!r} declares unsupported scan mode(s): "
            f"{', '.join(sorted(unknown_modes))}"
        )
    if not isinstance(contract["timeout"], int | float) or contract["timeout"] <= 0:
        raise ValueError(f"adapter {contract['id']!r} must declare a positive timeout")
