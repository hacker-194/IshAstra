"""Runtime limits are parsed and validated in one place."""

from __future__ import annotations

from ishastra.config import Settings


def test_runtime_limits_read_from_env(monkeypatch) -> None:
    monkeypatch.setenv("ISHASTRA_SCOPE_RESOLVE_CACHE_TTL_SECONDS", "2.5")
    monkeypatch.setenv("ISHASTRA_DISK_RESERVE_MB", "8")
    settings = Settings.from_env()
    assert settings.scope_resolve_cache_ttl_seconds == 2.5
    assert settings.evidence_disk_reserve_mb == 8


def test_invalid_runtime_limits_fall_back(monkeypatch) -> None:
    monkeypatch.setenv("ISHASTRA_SCOPE_RESOLVE_CACHE_TTL_SECONDS", "not-a-number")
    monkeypatch.setenv("ISHASTRA_DISK_RESERVE_MB", "not-a-number")
    settings = Settings.from_env()
    assert settings.scope_resolve_cache_ttl_seconds == 5.0
    assert settings.evidence_disk_reserve_mb == 64


def test_negative_runtime_limits_clamp_to_zero(monkeypatch) -> None:
    monkeypatch.setenv("ISHASTRA_SCOPE_RESOLVE_CACHE_TTL_SECONDS", "-1")
    monkeypatch.setenv("ISHASTRA_DISK_RESERVE_MB", "-5")
    settings = Settings.from_env()
    assert settings.scope_resolve_cache_ttl_seconds == 0.0
    assert settings.evidence_disk_reserve_mb == 0
