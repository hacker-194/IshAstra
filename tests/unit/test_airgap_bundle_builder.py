from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _module():
    spec = importlib.util.spec_from_file_location(
        "build_airgap_bundle", ROOT / "scripts" / "build_airgap_bundle.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_compose_for_airgap_is_offline_and_pinned() -> None:
    module = _module()
    compose = module._compose_for_airgap(
        app_image="ishastra:4.0.2",
        postgres_image="postgres:16-alpine",
        redis_image="redis:7-alpine",
        caddy_image="caddy:2-alpine",
    )
    services = compose["services"]
    assert "build" not in services["ishastra"]
    assert services["ishastra"]["pull_policy"] == "never"
    assert services["ishastra"]["image"] == "ishastra:4.0.2"
    assert services["postgres"]["image"] == "postgres:16-alpine"
    assert services["redis"]["image"] == "redis:7-alpine"
    assert services["caddy"]["image"] == "caddy:2-alpine"
    assert "./postgres/initdb:/docker-entrypoint-initdb.d:ro" in services["postgres"]["volumes"]
    for service in services.values():
        if isinstance(service, dict) and "image" in service:
            assert "build" not in service
            assert service["pull_policy"] == "never"


def test_provenance_statement_shape() -> None:
    module = _module()
    statement = module._provenance(
        version="4.0.2",
        subjects=[{"name": "bundle.tar.gz", "digest": {"sha256": "0" * 64}}],
        source_uri="https://github.com/hacker-194/IshAstra",
        commit="abc123",
        builder_id="local-test",
        started="2026-12-20T00:00:00Z",
    )
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["predicateType"] == "https://slsa.dev/provenance/v1"
    assert statement["subject"][0]["digest"]["sha256"] == "0" * 64
    assert statement["predicate"]["runDetails"]["builder"]["id"] == "local-test"
