#!/usr/bin/env python3

from __future__ import annotations

import sys

from ishastra.gate import ScopeGate, configure


def main() -> int:
    target = sys.argv[1] if len(sys.argv) > 1 else "https://out-of-scope.example/"
    scope = configure(
        program="Standalone gate example",
        authorized_by="Example operator",
        authorization_ref="EXAMPLE-001",
        include=["example.com"],
        allowed_ports=[443],
    )
    result = ScopeGate.validate_outbound(target, scope)
    if not result.allowed:
        print(f"BLOCKED {target}: {result.denial_code}: {result.reason}")
        return 2
    print(f"ALLOWED {target}: {result.host}:{result.port} -> {', '.join(result.resolved_ips)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
