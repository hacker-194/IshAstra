"""Resolution reuse: one lookup per job, with a short positive TTL across jobs."""

from __future__ import annotations

import socket

import pytest

from ishastra.security.authorization import scope as scope_module

ADDRESS = "93.184.216.34"


@pytest.fixture(autouse=True)
def _clear_caches():
    scope_module.clear_resolution_cache()
    yield
    scope_module.clear_resolution_cache()


def _infos(address: str = ADDRESS):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]


def _install(monkeypatch, calls: list[str], answer: str | None = ADDRESS) -> None:
    def fake(host, port=None, proto=None, **kwargs):
        calls.append(host)
        return _infos() if answer is not None else []

    monkeypatch.setattr(scope_module.socket, "getaddrinfo", fake)
    monkeypatch.setattr(scope_module, "_host_buckets", {})


def test_resolutions_are_reused_inside_one_job(monkeypatch) -> None:
    calls: list[str] = []
    _install(monkeypatch, calls)

    token = scope_module.begin_resolution_cache()
    try:
        first = scope_module.resolve_sync("example.com", 443)
        second = scope_module.resolve_sync("example.com", 443)
        third = scope_module.resolve_sync("example.com", 8443)
    finally:
        scope_module.end_resolution_cache(token)

    assert first == second == third == [ADDRESS]
    assert calls == ["example.com"], "one DNS lookup should serve the whole job"


def test_a_following_submission_reuses_the_short_ttl(monkeypatch) -> None:
    """The next job within the TTL reuses the answer instead of resolving again."""
    calls: list[str] = []
    _install(monkeypatch, calls)

    token = scope_module.begin_resolution_cache()
    try:
        scope_module.resolve_sync("example.com", 443)
    finally:
        scope_module.end_resolution_cache(token)

    scope_module.resolve_sync("example.com", 443)
    assert calls == ["example.com"]


def test_expired_ttl_resolves_again(monkeypatch) -> None:
    calls: list[str] = []
    _install(monkeypatch, calls)
    scope_module.resolve_sync("example.com", 443)
    assert calls == ["example.com"]

    scope_module._resolution_ttl["example.com"] = (
        scope_module.time.monotonic() - scope_module._resolve_cache_ttl() - 1,
        (ADDRESS,),
    )
    scope_module.resolve_sync("example.com", 443)
    assert calls == ["example.com", "example.com"]


def test_zero_ttl_disables_cross_job_reuse(monkeypatch) -> None:
    from types import SimpleNamespace

    calls: list[str] = []
    _install(monkeypatch, calls)
    monkeypatch.setattr(
        "ishastra.config.get_settings",
        lambda: SimpleNamespace(scope_resolve_cache_ttl_seconds=0.0),
    )

    scope_module.resolve_sync("example.com", 443)
    scope_module.resolve_sync("example.com", 443)
    assert calls == ["example.com", "example.com"]


def test_failed_resolutions_are_not_cached(monkeypatch) -> None:
    calls: list[str] = []
    _install(monkeypatch, calls, answer=None)

    token = scope_module.begin_resolution_cache()
    try:
        assert scope_module.resolve_sync("example.com", 443) == []
        assert scope_module.resolve_sync("example.com", 443) == []
    finally:
        scope_module.end_resolution_cache(token)

    assert calls == ["example.com", "example.com"]
