from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from ishastra.gate import ScopeGate, configure


def test_standalone_program_is_blocked_from_out_of_scope_target() -> None:
    script = Path(__file__).resolve().parents[2] / "examples" / "standalone_gate.py"
    completed = subprocess.run(
        [sys.executable, str(script), "https://out-of-scope.example/"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 2, completed.stderr
    assert "BLOCKED" in completed.stdout
    assert "not in the authorized scope" in completed.stdout


def test_gate_import_has_no_platform_modules() -> None:
    code = """
import sys
import ishastra.gate
banned = {"fastapi", "starlette", "sqlalchemy", "ishastra.api", "ishastra.core.store"}
loaded = sorted(name for name in banned if name in sys.modules)
if loaded:
    raise SystemExit("platform modules loaded: " + ", ".join(loaded))
print("standalone")
"""
    completed = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "standalone"


def test_scope_gate_reports_the_denial() -> None:
    scope = configure(
        program="standalone test",
        authorized_by="tester",
        authorization_ref="TEST-1",
        include=["example.com"],
        allowed_ports=[443],
    )
    result = ScopeGate.validate_outbound("https://other.example/", scope)
    assert result.allowed is False
    assert result.denial_code == "out_of_scope"
