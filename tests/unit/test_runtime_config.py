"""Runtime limits are parsed and validated in one place."""

from __future__ import annotations

from ishastra.config import Settings


def test_runtime_limits_read_from_env(monkeypatch) -> None:
    monkeypatch.setenv("ISHASTRA_SCOPE_RESOLVE_CACHE_TTL_SECONDS", "2.5")
    monkeypatch.setenv("ISHASTRA_QUEUE_MAX", "8")
    settings = Settings.from_env()
    assert settings.scope_resolve_cache_ttl_seconds == 2.5
    assert settings.queue_max == 8


def test_invalid_runtime_limits_fall_back(monkeypatch) -> None:
    monkeypatch.setenv("ISHASTRA_SCOPE_RESOLVE_CACHE_TTL_SECONDS", "not-a-number")
    monkeypatch.setenv("ISHASTRA_QUEUE_MAX", "not-a-number")
    settings = Settings.from_env()
    assert settings.scope_resolve_cache_ttl_seconds == 5.0
    assert settings.queue_max == 32


def test_negative_runtime_limits_clamp_to_minimum(monkeypatch) -> None:
    monkeypatch.setenv("ISHASTRA_SCOPE_RESOLVE_CACHE_TTL_SECONDS", "-1")
    monkeypatch.setenv("ISHASTRA_QUEUE_MAX", "-5")
    settings = Settings.from_env()
    assert settings.scope_resolve_cache_ttl_seconds == 0.0
    assert settings.queue_max == 1
