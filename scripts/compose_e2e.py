"""Readiness and authorization checks for an isolated Compose deployment.

The CI job starts `deploy/single-host/compose.yaml` with `compose.ci.yaml` and
checks the control plane from the host. It deliberately does not run an
assessment: production workers do not yet issue per-job gateway capabilities,
so outbound access is blocked by the deployment network boundary.

Usage:
    python scripts/compose_e2e.py --base-url http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import json
import os
import sys

# Readiness check owns the gate/reporting helpers; reuse them instead of
# keeping two spellings of "PASS/FAIL and exit 1".
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from readiness_check import Gate, request  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--api-key", default=os.environ.get("ISHASTRA_API_KEY", ""))
    parser.add_argument(
        "--out-of-scope",
        default="http://out-of-scope.invalid/",
        help="target the scope document must refuse",
    )
    args = parser.parse_args()

    if not args.api_key:
        print("FAIL  api key  ISHASTRA_API_KEY is empty")
        return 1

    base = args.base_url.rstrip("/")
    auth = {"Authorization": f"Bearer {args.api_key}", "Content-Type": "application/json"}
    gate = Gate()

    status, _ = request(f"{base}/api/health")
    gate.check("health", status == 200, f"status {status}")
    status, _ = request(f"{base}/api/ready")
    gate.check("ready", status == 200, f"status {status}")

    status, payload = request(f"{base}/api/scope", headers=auth)
    scope = json.loads(payload or b"{}") if status == 200 else {}
    gate.check("scope configured", scope.get("configured") is True, f"status {status}")
    gate.check("scope configured", bool(scope.get("include")), f"include={scope.get('include')}")

    status, _ = request(
        f"{base}/api/assess",
        method="POST",
        headers=auth,
        body={"target": args.out_of_scope, "profile": "web"},
    )
    gate.check("out-of-scope target refused", status == 403, f"status {status}")

    gate.check("unauthenticated read refused", request(f"{base}/api/findings")[0] == 401)

    return gate.summary()


if __name__ == "__main__":
    sys.exit(main())
