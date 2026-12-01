"""The repository secret scan must catch generated credentials and tracked files."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_secrets.py"


def _load_scan():
    spec = importlib.util.spec_from_file_location("check_secrets_under_test", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_live_stripe_key_is_reported(tmp_path: Path) -> None:
    fake_key = "sk_" + "live_" + "A" * 24
    (tmp_path / "values.yaml").write_text(f'key: "{fake_key}"\n')
    findings = _load_scan().scan(tmp_path)
    assert any(kind == "stripe live key" for _, _, kind, _ in findings)


def test_documented_example_aws_ids_are_not_reported(tmp_path: Path) -> None:
    (tmp_path / "AUDIT.md").write_text("`ASIAIOSFODNN7EXAMPLE` and `ASIA4M7Q7UWXAMPLEKEY`\n")
    assert _load_scan().scan(tmp_path) == []


def test_tracked_generated_values_file_is_reported(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "values-secrets.yaml").write_text("secrets: {}\n")
    subprocess.run(
        ["git", "-C", str(tmp_path), "add", "values-secrets.yaml"],
        check=True,
    )

    findings = _load_scan().scan(tmp_path)

    assert any("tracked generated secret file" in kind for _, _, kind, _ in findings)


def test_helm_secret_template_is_not_reported(tmp_path: Path) -> None:
    template = tmp_path / "deploy" / "helm" / "ishastra" / "templates" / "secrets.yaml"
    template.parent.mkdir(parents=True)
    template.write_text("kind: Secret\n")

    assert _load_scan().scan(tmp_path) == []
