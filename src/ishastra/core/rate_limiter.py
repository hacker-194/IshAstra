from __future__ import annotations

import threading
import time
from dataclasses import dataclass


class RequestCapExceeded(RuntimeError):
    pass


@dataclass
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after: float


class TokenBucket:
    def __init__(self, rate_limit_rps: float) -> None:
        self.rate_limit_rps = rate_limit_rps
        self._capacity = max(1, int(rate_limit_rps)) if rate_limit_rps > 0 else 0
        self._tokens = float(self._capacity)
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        if self.rate_limit_rps <= 0:
            return
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(self._capacity, self._tokens + elapsed * self.rate_limit_rps)
        self._last_refill = now

    def try_consume(self, tokens: int = 1) -> RateLimitResult:
        if self.rate_limit_rps <= 0:
            return RateLimitResult(
                allowed=True,
                limit=0,
                remaining=0,
                retry_after=0.0,
            )

        with self._lock:
            self._refill()
            if self._tokens >= tokens:
                self._tokens -= tokens
                return RateLimitResult(
                    allowed=True,
                    limit=self._capacity,
                    remaining=int(self._tokens),
                    retry_after=0.0,
                )
            needed = tokens - self._tokens
            retry_after = needed / self.rate_limit_rps
            return RateLimitResult(
                allowed=False,
                limit=self._capacity,
                remaining=int(self._tokens),
                retry_after=retry_after,
            )

    def consume(self, tokens: int = 1) -> float:
        if self.rate_limit_rps <= 0:
            return 0.0

        waited = 0.0
        while True:
            result = self.try_consume(tokens)
            if result.allowed:
                return waited
            time.sleep(result.retry_after)
            waited += result.retry_after

    def reset(self) -> None:
        with self._lock:
            self._tokens = float(self._capacity)
            self._last_refill = time.monotonic()


class JobRateLimiter:
    def __init__(
        self,
        rate_limit_rps: float,
        max_requests: int = 0,
        *,
        target_rate_limit_rps: float = 0,
        max_requests_per_target: int = 0,
    ) -> None:
        self._bucket = TokenBucket(rate_limit_rps)
        self._enabled = rate_limit_rps > 0
        self._max_requests = max(0, int(max_requests))
        self._requests = 0
        self._target_rate = max(0.0, float(target_rate_limit_rps or 0))
        self._max_requests_per_target = max(0, int(max_requests_per_target))
        self._target_buckets: dict[str, TokenBucket] = {}
        self._requests_by_target: dict[str, int] = {}
        self._count_lock = threading.Lock()

    @staticmethod
    def _normalize_target(target: str | None) -> str | None:
        if not target or not isinstance(target, str):
            return None
        value = target.strip().lower().rstrip(".")
        return value or None

    def charge_request(self, target: str | None = None) -> None:
        host = self._normalize_target(target)
        with self._count_lock:
            if self._max_requests and self._requests >= self._max_requests:
                raise RequestCapExceeded(f"request cap exceeded ({self._max_requests} requests)")
            if (
                host
                and self._max_requests_per_target
                and self._requests_by_target.get(host, 0) >= self._max_requests_per_target
            ):
                raise RequestCapExceeded(
                    f"target request cap exceeded ({self._max_requests_per_target} requests for {host})"
                )
            self._requests += 1
            if host:
                self._requests_by_target[host] = self._requests_by_target.get(host, 0) + 1

    @property
    def requests_used(self) -> int:
        return self._requests

    @property
    def max_requests(self) -> int:
        return self._max_requests

    @property
    def max_requests_per_target(self) -> int:
        return self._max_requests_per_target

    def pace(self, target: str | None = None) -> None:
        if self._enabled:
            self._bucket.consume(1)
        host = self._normalize_target(target)
        if host and self._target_rate > 0:
            with self._count_lock:
                bucket = self._target_buckets.get(host)
                if bucket is None:
                    bucket = TokenBucket(self._target_rate)
                    self._target_buckets[host] = bucket
            bucket.consume(1)

    def try_pace(self) -> RateLimitResult:
        if not self._enabled:
            return RateLimitResult(
                allowed=True,
                limit=0,
                remaining=0,
                retry_after=0.0,
            )
        return self._bucket.try_consume(1)

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def rate_limit_rps(self) -> float:
        return self._bucket.rate_limit_rps
