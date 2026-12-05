"""End-to-end assessment throughput benchmark.

Starts a real uvicorn API with a bounded in-process worker pool and a temporary
SQLite database, then submits assessments against the loopback detection lab.
Unlike ``load_check.py`` this exercises scope checks, adapter execution, job
persistence and finding writes — the work an assessment actually does.

Submissions can be paced (``--rate`` jobs/s) with only ``--in-flight`` jobs
outstanding. A queue-full ``503`` is retried with backoff, so a long soak stays
below ``ISHASTRA_QUEUE_MAX`` instead of aborting.

The result is a single-machine measurement, not a capacity commitment.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

import httpx

from ishastra.lab.target import LabTarget

API_KEY = secrets.token_urlsafe(24)
AUDIT_KEY = secrets.token_urlsafe(24)
TERMINAL = {"completed", "partial", "failed", "cancelled"}


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(fraction * (len(ordered) - 1))))
    return ordered[index]


class Pacer:
    """Emit one submission slot every ``1/rate`` seconds for ``duration`` seconds.

    ``rate=0`` means as fast as the in-flight limit allows. ``duration=0`` means
    no time limit. A ``clock`` is injectable so the pacing is testable without
    sleeping.
    """

    def __init__(
        self,
        rate: float,
        duration: float,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate < 0:
            raise ValueError("rate must not be negative")
        if duration < 0:
            raise ValueError("duration must not be negative")
        self._clock = clock
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self.duration = duration
        self.started = clock()
        self.next_slot = self.started
        self.expired = False

    def wait(self) -> float | None:
        """Seconds to sleep before the next submission, or None when time is up."""
        now = self._clock()
        if self.duration and now - self.started >= self.duration:
            self.expired = True
            return None
        if not self.interval:
            return 0.0
        delay = max(0.0, self.next_slot - now)
        self.next_slot = max(self.next_slot + self.interval, now)
        return delay


async def _wait_for_health(client: httpx.AsyncClient, base_url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if (await client.get(f"{base_url}/api/health")).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        await asyncio.sleep(0.2)
    raise RuntimeError("API did not become healthy within the timeout")


async def _submit_with_retry(
    client: httpx.AsyncClient, base_url: str, headers: dict[str, str], target_url: str
) -> str:
    """Submit one job, backing off when the bounded queue answers 503."""
    for attempt in range(7):
        response = await client.post(
            f"{base_url}/api/assess",
            headers=headers,
            json={"target": target_url, "profile": "web", "wait": False},
        )
        if response.status_code == 503 and attempt < 6:
            await asyncio.sleep(min(8.0, 0.25 * 2**attempt))
            continue
        response.raise_for_status()
        return response.json()["id"]
    raise RuntimeError("unreachable")


async def _run(
    base_url: str,
    target_url: str,
    *,
    jobs: int,
    in_flight: int,
    rate: float,
    duration: float,
    timeout: float,
) -> tuple[list[dict], list[float], float, int]:
    headers = {"Authorization": f"Bearer {API_KEY}"}
    pacer = Pacer(rate, duration)
    submitted_at: dict[str, float] = {}
    rows: list[dict] = []
    latencies: list[float] = []
    submitted = 0

    async with httpx.AsyncClient(timeout=30.0) as client:
        await _wait_for_health(client, base_url)
        started = time.monotonic()
        drain_deadline = started + (duration if duration else 0.0) + timeout

        while True:
            if not submitted_at and ((jobs and submitted >= jobs) or pacer.expired):
                break
            if not submitted_at and time.monotonic() >= drain_deadline:
                break

            while (
                len(submitted_at) < in_flight
                and not (jobs and submitted >= jobs)
                and not pacer.expired
            ):
                delay = pacer.wait()
                if delay is None:
                    break
                if delay:
                    await asyncio.sleep(delay)
                job_id = await _submit_with_retry(client, base_url, headers, target_url)
                submitted_at[job_id] = time.monotonic()
                submitted += 1

            for job_id in list(submitted_at):
                response = await client.get(f"{base_url}/api/assess/{job_id}", headers=headers)
                if response.status_code != 200:
                    continue
                row = response.json()
                if row["state"] in TERMINAL:
                    latencies.append((time.monotonic() - submitted_at.pop(job_id)) * 1000)
                    rows.append(row)

            if time.monotonic() >= drain_deadline:
                break
            await asyncio.sleep(0.1)

        for job_id in submitted_at:
            rows.append({"id": job_id, "state": "timed_out"})
        wall_seconds = time.monotonic() - started

    return rows, latencies, wall_seconds, submitted


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=50, help="Total jobs; 0 with --duration")
    parser.add_argument(
        "--in-flight", type=int, default=10, help="Concurrent outstanding jobs"
    )
    parser.add_argument(
        "--submit-concurrency", type=int, default=None, help="Alias for --in-flight"
    )
    parser.add_argument("--rate", type=float, default=0.0, help="Submissions per second")
    parser.add_argument("--duration", type=float, default=0.0, help="Soak seconds")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--port", type=int, default=8098)
    parser.add_argument(
        "--database-url",
        default="",
        help="PostgreSQL DSN (default: temporary SQLite database)",
    )
    args = parser.parse_args()
    if args.submit_concurrency is not None:
        args.in_flight = args.submit_concurrency
    if args.jobs <= 0 and args.duration <= 0:
        parser.error("--jobs must be positive unless --duration is set")
    if args.duration and args.rate <= 0:
        parser.error("--duration requires a positive --rate")

    repo_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="ishastra-assessment-load-") as tmp, LabTarget() as lab:
        scope_path = Path(tmp) / "scope.json"
        scope_path.write_text(
            json.dumps(
                {
                    "program": "Ishastra assessment load check",
                    "authorized_by": "Benchmark",
                    "authorization_ref": "BENCH-ASSESS",
                    "include": ["127.0.0.1"],
                    "authorized_networks": ["127.0.0.1/32"],
                    "allowed_ports": [lab.port],
                }
            )
        )
        env = os.environ.copy()
        env.update(
            {
                "ISHASTRA_DATABASE_URL": args.database_url,
                "ISHASTRA_API_KEY": API_KEY,
                "ISHASTRA_AUDIT_HMAC_KEY": AUDIT_KEY,
                "ISHASTRA_DB": str(Path(tmp) / "assess.db") if not args.database_url else "",
                "ISHASTRA_SCOPE_FILE": str(scope_path),
                "ISHASTRA_SCOPE_MODE": "global",
                "ISHASTRA_WORKERS": str(args.workers),
                "ISHASTRA_QUEUE_MAX": "128",
                "ISHASTRA_RATE_LIMIT_DISABLED": "1",
                "ISHASTRA_SKIP_REDIS_INIT": "1",
                "ISHASTRA_LOG_LEVEL": "WARNING",
            }
        )
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "ishastra.api.app:create_app",
                "--factory",
                "--host",
                "127.0.0.1",
                "--port",
                str(args.port),
                "--log-level",
                "warning",
            ],
            cwd=repo_root,
            env=env,
        )
        try:
            rows, latencies, wall_seconds, submitted = asyncio.run(
                _run(
                    f"http://127.0.0.1:{args.port}",
                    f"{lab.base_url}/",
                    jobs=args.jobs,
                    in_flight=args.in_flight,
                    rate=args.rate,
                    duration=args.duration,
                    timeout=args.timeout,
                )
            )
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()

    states: dict[str, int] = {}
    for row in rows:
        states[row["state"]] = states.get(row["state"], 0) + 1
    completed = states.get("completed", 0) + states.get("partial", 0)
    failed = len(rows) - completed

    print(f"submitted: {submitted}")
    print(f"jobs: {len(rows)}")
    print(f"in-flight: {args.in_flight}")
    print(f"rate: {args.rate:.2f} jobs/s" if args.rate else "rate: unpaced")
    print(f"worker concurrency: {args.workers}")
    print(f"states: {states}")
    print(f"throughput: {len(rows) / wall_seconds:.2f} jobs/s")
    if latencies:
        print(f"job latency p50: {statistics.median(latencies):.1f} ms")
        print(f"job latency p95: {_percentile(latencies, 0.95):.1f} ms")
        print(f"job latency p99: {_percentile(latencies, 0.99):.1f} ms")
    print(f"wall time: {wall_seconds:.2f} s")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
