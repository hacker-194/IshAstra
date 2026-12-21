from __future__ import annotations

import threading
import time
from unittest.mock import patch

from ishastra.core.rate_limiter import JobRateLimiter, RateLimitResult, TokenBucket


class TestTokenBucket:
    def test_unlimited_bucket_allows_all_requests(self) -> None:
        bucket = TokenBucket(0)
        for _ in range(100):
            result = bucket.try_consume()
            assert result.allowed is True
            assert result.limit == 0

    def test_bucket_allows_burst_up_to_capacity(self) -> None:
        bucket = TokenBucket(10)
        for i in range(10):
            result = bucket.try_consume()
            assert result.allowed is True
            assert result.remaining == 9 - i

    def test_bucket_rejects_when_empty(self) -> None:
        bucket = TokenBucket(2)
        bucket.try_consume()
        bucket.try_consume()
        result = bucket.try_consume()
        assert result.allowed is False
        assert result.retry_after > 0

    def test_bucket_refills_over_time(self) -> None:
        bucket = TokenBucket(10)
        bucket.try_consume(10)
        time.sleep(0.2)
        result = bucket.try_consume()
        assert result.allowed is True

    def test_consume_blocks_until_available(self) -> None:
        bucket = TokenBucket(5)
        bucket.try_consume(5)
        start = time.monotonic()
        waited = bucket.consume(1)
        elapsed = time.monotonic() - start
        assert waited > 0
        assert elapsed >= waited * 0.9

    def test_reset_restores_full_capacity(self) -> None:
        bucket = TokenBucket(5)
        bucket.try_consume(5)
        bucket.reset()
        result = bucket.try_consume()
        assert result.allowed is True
        assert result.remaining == 4

    def test_thread_safety(self) -> None:
        bucket = TokenBucket(100)
        allowed_count = 0
        rejected_count = 0
        lock = threading.Lock()

        def worker():
            nonlocal allowed_count, rejected_count
            try:
                for _ in range(25):
                    result = bucket.try_consume()
                    with lock:
                        if result.allowed:
                            allowed_count += 1
                        else:
                            rejected_count += 1
            except Exception:
                with lock:
                    rejected_count += 1

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert allowed_count == 100
        assert rejected_count == 0

    def test_rate_limit_result_fields(self) -> None:
        bucket = TokenBucket(10)
        result = bucket.try_consume()
        assert isinstance(result, RateLimitResult)
        assert hasattr(result, "allowed")
        assert hasattr(result, "limit")
        assert hasattr(result, "remaining")
        assert hasattr(result, "retry_after")


class TestJobRateLimiter:
    def test_disabled_when_rate_limit_is_zero(self) -> None:
        limiter = JobRateLimiter(0)
        assert limiter.enabled is False
        assert limiter.rate_limit_rps == 0
        start = time.monotonic()
        limiter.pace()
        assert time.monotonic() - start < 0.01

    def test_enabled_when_rate_limit_positive(self) -> None:
        limiter = JobRateLimiter(10)
        assert limiter.enabled is True
        assert limiter.rate_limit_rps == 10

    def test_pace_enforces_rate_limit(self) -> None:
        limiter = JobRateLimiter(10)
        for _ in range(10):
            limiter.pace()
        start = time.monotonic()
        for _ in range(5):
            limiter.pace()
        elapsed = time.monotonic() - start
        assert elapsed >= 0.4

    def test_try_pace_returns_result(self) -> None:
        limiter = JobRateLimiter(10)
        result = limiter.try_pace()
        assert isinstance(result, RateLimitResult)
        assert result.allowed is True
        assert result.limit == 10

    def test_try_pace_rejects_when_exhausted(self) -> None:
        limiter = JobRateLimiter(2)
        limiter.try_pace()
        limiter.try_pace()
        result = limiter.try_pace()
        assert result.allowed is False
        assert result.retry_after > 0


class TestRateLimiterIntegration:
    def test_job_creates_rate_limiter_from_roe(self) -> None:
        from ishastra.core.jobs import prepare
        from ishastra.core.scope import Scope

        scope = Scope(
            program="test",
            authorized_by="tester",
            authorization_ref="ref",
            include=("example.com",),
            rules_of_engagement={"rate_limit_rps": 50},
        )

        job = prepare("https://example.com", scope_snapshot=scope)
        assert job.policy.get("rate_limit_rps") == 50

    @patch("ishastra.core.jobs.adapter_module.select")
    def test_job_passes_rate_limiter_to_adapters(self, mock_select) -> None:
        from ishastra.core.adapters import AdapterResult
        from ishastra.core.jobs import execute, prepare
        from ishastra.core.scope import Scope

        class MockAdapter:
            id = "mock"
            requires = ()

            def available(self):
                return True, "ok"

            def assess(self, target, timeout, cancel, context):
                assert "rate_limiter" in context
                assert context["rate_limiter"] is not None
                assert context["rate_limiter"].enabled is True
                return AdapterResult()

        mock_select.return_value = [MockAdapter()]

        scope = Scope(
            program="test",
            authorized_by="tester",
            authorization_ref="ref",
            include=("example.com",),
            rules_of_engagement={"rate_limit_rps": 10},
        )

        job = prepare("https://example.com", scope_snapshot=scope)
        execute(job)

        assert job.state.value == "completed"


class TestProbeWithRateLimiter:
    def test_probe_uses_rate_limiter_when_provided(self) -> None:
        from ishastra.core.probe import EndpointProbe
        from ishastra.core.rate_limiter import JobRateLimiter

        limiter = JobRateLimiter(100)
        probe = EndpointProbe(timeout=1.0, rate_limiter=limiter)
        calls = []
        limiter.pace = lambda target=None: calls.append(target)
        probe._pace("example.com")
        assert calls == ["example.com"]

    def test_probe_fallback_to_min_interval_when_no_limiter(self) -> None:
        from ishastra.core.probe import EndpointProbe

        probe = EndpointProbe(timeout=1.0, rate_limit_rps=10)
        start = time.monotonic()
        probe._pace("example.com")
        probe._pace("example.com")
        elapsed = time.monotonic() - start

        assert elapsed >= 0.08


class TestRateLimitEdgeCases:
    def test_very_high_rate_limit(self) -> None:
        limiter = JobRateLimiter(10000)
        start = time.monotonic()
        for _ in range(100):
            limiter.pace()
        elapsed = time.monotonic() - start
        assert elapsed < 0.1

    def test_fractional_rate_limit(self) -> None:
        limiter = JobRateLimiter(0.5)
        assert limiter.enabled is True
        assert limiter.rate_limit_rps == 0.5

    def test_rate_limit_result_retry_after_calculation(self) -> None:
        bucket = TokenBucket(2)
        bucket.try_consume(2)
        result = bucket.try_consume()
        assert result.allowed is False
        assert 0.4 < result.retry_after < 0.6

    def test_multiple_tokens_consumed_at_once(self) -> None:
        bucket = TokenBucket(10)
        result = bucket.try_consume(5)
        assert result.allowed is True
        assert result.remaining == 5

        result = bucket.try_consume(6)
        assert result.allowed is False
