#!/usr/bin/env python3
"""Multi-worker soak baseline against PostgreSQL.

Starts a static target and the API (N worker threads, Postgres-backed), drives
real inline assessments plus reads for a fixed duration, and writes a JSON
report with throughput, latency percentiles, queue rejections, server RSS and
database connection count.

Usage:
    docker run -d --rm -e POSTGRES_PASSWORD=soakpass \
        -e POSTGRES_DB=ishastra_soak -p 55432:5432 postgres:16-alpine
    .venv/bin/python scripts/postgres_soak.py \
        --dsn postgresql://postgres:soakpass@127.0.0.1:55432/ishastra_soak \
        --workers 4 --clients 20 --duration 30 --out /tmp/soak-w4.json

The report is a measurement of this host, not a capacity guarantee.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import random
import signal
import socket
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import asyncpg
import httpx

ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_port(port: int, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"nothing listening on 127.0.0.1:{port} after {timeout}s")


async def _wait_for_pg(dsn: str, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            conn = await asyncpg.connect(dsn, timeout=5)
            await conn.execute("SELECT 1")
            await conn.close()
            return
        except Exception as exc:  # noqa: BLE001 - retried until the deadline
            last = exc
            await asyncio.sleep(0.5)
    raise RuntimeError(f"PostgreSQL not ready: {last}")


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round((percentile / 100) * (len(ordered) - 1))))
    return round(ordered[index], 2)


def _rss_mb(pid: int) -> dict[str, float]:
    try:
        status = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return {"current_mb": 0.0, "peak_mb": 0.0}
    values = {}
    for line in status.splitlines():
        key, _, value = line.partition(":")
        if key in {"VmRSS", "VmHWM"}:
            values[key] = round(int(value.split()[0]) / 1024, 1)
    return {"current_mb": values.get("VmRSS", 0.0), "peak_mb": values.get("VmHWM", 0.0)}


async def _drive(
    client: httpx.AsyncClient,
    *,
    auth: dict[str, str],
    target: str,
    duration: float,
    assess_pause: float,
    stop: asyncio.Event,
    stats: dict,
) -> None:
    deadline = time.monotonic() + duration
    lock = asyncio.Lock()

    async def record(name: str, coro) -> None:
        started = time.perf_counter()
        status = 0
        try:
            response = await coro
            status = response.status_code
        except Exception:  # noqa: BLE001 - counted as a transport failure
            status = 0
        elapsed = (time.perf_counter() - started) * 1000
        async with lock:
            stats["latency_ms"][name].append(elapsed)
            stats["status"][name][str(status)] = stats["status"][name].get(str(status), 0) + 1

    while not stop.is_set() and time.monotonic() < deadline:
        # Keep the offered assessment rate under the scope resolver's per-host
        # budget (64 burst / 64 per second); above it the gate refuses targets
        # with "cannot resolve ... (timeout or overload)" instead of scanning.
        choice = random.choices(("assess", "list", "health"), weights=(2, 2, 1))[0]
        if choice == "assess":
            await record(
                "assess",
                client.post(
                    "/api/assess",
                    headers=auth,
                    json={"target": target, "profile": "web", "wait": True, "timeout": 20},
                ),
            )
            # Pace submissions: without a floor, a failing assessment returns
            # faster than the scope resolver refills and the run measures
            # rejections instead of scans.
            await asyncio.sleep(assess_pause)
        elif choice == "list":
            await record("list", client.get("/api/assess?page_size=20", headers=auth))
        else:
            await record("health", client.get("/api/health"))


async def _run_load(
    *,
    base_url: str,
    api_key: str,
    target: str,
    clients: int,
    duration: float,
    assess_rps: float,
) -> dict:
    auth = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    stats: dict = {
        "latency_ms": {"assess": [], "list": [], "health": []},
        "status": {"assess": {}, "list": {}, "health": {}},
    }
    stop = asyncio.Event()
    limits = httpx.Limits(max_connections=clients + 5, max_keepalive_connections=clients)
    async with httpx.AsyncClient(base_url=base_url, timeout=httpx.Timeout(30.0), limits=limits) as client:
        started = time.monotonic()
        await asyncio.gather(
            *(
                _drive(
                    client,
                    auth=auth,
                    target=target,
                    duration=duration,
                    assess_pause=clients / assess_rps,
                    stop=stop,
                    stats=stats,
                )
                for _ in range(clients)
            )
        )
        elapsed = time.monotonic() - started

    result: dict = {"duration_seconds": round(elapsed, 2), "endpoints": {}}
    total_requests = 0
    total_failures = 0
    total_queue_rejections = 0
    for name, latencies in stats["latency_ms"].items():
        statuses = stats["status"][name]
        count = len(latencies)
        total_requests += count
        failures = sum(v for k, v in statuses.items() if k == "0" or k.startswith("5"))
        rejections = statuses.get("503", 0)
        total_failures += failures
        total_queue_rejections += rejections
        result["endpoints"][name] = {
            "requests": count,
            "rps": round(count / elapsed, 2) if elapsed else 0.0,
            "status": statuses,
            "failures": failures,
            "latency_ms": {
                "p50": _percentile(latencies, 50),
                "p95": _percentile(latencies, 95),
                "p99": _percentile(latencies, 99),
                "max": round(max(latencies), 2) if latencies else 0.0,
            },
        }
    result.update(
        requests=total_requests,
        rps=round(total_requests / elapsed, 2) if elapsed else 0.0,
        failures=total_failures,
        queue_rejections=total_queue_rejections,
        error_rate=round(total_failures / total_requests, 4) if total_requests else 0.0,
    )
    return result


async def _pg_job_summary(dsn: str, since: float) -> dict:
    """Job outcomes created during this run, so load cannot hide rejections."""
    try:
        conn = await asyncpg.connect(dsn, timeout=5)
    except Exception:  # noqa: BLE001 - the request metrics still stand
        return {}
    try:
        rows = await conn.fetch(
            "SELECT state, count(*) AS count FROM jobs WHERE created_at >= $1 GROUP BY state",
            since,
        )
        findings = await conn.fetchval(
            "SELECT count(*) FROM findings f JOIN jobs j ON j.id = f.job_id WHERE j.created_at >= $1",
            since,
        )
        return {
            "states": {row["state"]: int(row["count"]) for row in rows},
            "findings": int(findings or 0),
        }
    finally:
        await conn.close()


async def _reset_soak_db(dsn: str) -> None:
    """Clear the audit chain and jobs so a new HMAC key can start a clean run.

    Guarded by the caller: only databases whose name contains "soak" are reset.
    """
    conn = await asyncpg.connect(dsn, timeout=5)
    try:
        # A brand-new soak database has no schema until the server migrates it.
        await conn.execute(
            """
            DO $$ BEGIN
              IF to_regclass('public.audit_chain') IS NOT NULL THEN
                TRUNCATE audit_chain, audit_log, jobs, findings RESTART IDENTITY CASCADE;
              END IF;
            END $$;
            """
        )
    finally:
        await conn.close()


async def _pg_connections(dsn: str) -> int:
    try:
        conn = await asyncpg.connect(dsn, timeout=5)
    except Exception:  # noqa: BLE001 - the soak result still stands without it
        return 0
    try:
        return int(
            await conn.fetchval("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()")
        )
    finally:
        await conn.close()


def _start_server(env: dict[str, str], port: int, log_path: Path) -> subprocess.Popen:
    log = log_path.open("wb")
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
            str(port),
            "--log-level",
            "warning",
        ],
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    process._ishastra_log = log  # type: ignore[attr-defined]
    return process


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    with contextlib.suppress(Exception):
        process._ishastra_log.close()  # type: ignore[attr-defined]


async def _wait_health(base_url: str, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    async with httpx.AsyncClient(base_url=base_url, timeout=5.0) as client:
        while time.monotonic() < deadline:
            try:
                if (await client.get("/api/health")).status_code == 200:
                    return
            except Exception:  # noqa: BLE001 - retried until the deadline
                pass
            await asyncio.sleep(0.25)
    raise RuntimeError(f"API did not become healthy at {base_url}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dsn",
        default=os.environ.get("ISHASTRA_DATABASE_URL", ""),
        help="PostgreSQL DSN (must already exist and be reachable)",
    )
    parser.add_argument("--workers", type=int, default=2, help="ISHASTRA_WORKERS")
    parser.add_argument("--clients", type=int, default=20, help="concurrent HTTP clients")
    parser.add_argument("--duration", type=float, default=30.0, help="seconds of load")
    parser.add_argument(
        "--assess-rps",
        type=float,
        default=20.0,
        help="upper bound on assessment submissions per second across clients",
    )
    parser.add_argument("--out", type=Path, help="write the JSON report here")
    parser.add_argument(
        "--fresh",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="reset the soak database's audit chain and jobs before the run",
    )
    args = parser.parse_args()

    if not args.dsn.startswith(("postgres://", "postgresql://")):
        print("error: --dsn or ISHASTRA_DATABASE_URL must be a PostgreSQL DSN", file=sys.stderr)
        return 2

    asyncio.run(_wait_for_pg(args.dsn))
    database_name = args.dsn.rsplit("/", 1)[-1].split("?", 1)[0]
    if args.fresh:
        if "soak" not in database_name:
            print(
                "error: refusing to reset a database whose name does not contain 'soak'",
                file=sys.stderr,
            )
            return 2
        asyncio.run(_reset_soak_db(args.dsn))

    with tempfile.TemporaryDirectory(prefix="ishastra-soak-") as tmp:
        workspace = Path(tmp)
        target_port = _free_port()
        api_port = _free_port()

        from ishastra.cli import _prepare_demo_environment

        env = _prepare_demo_environment(workspace, port=target_port)
        env.update(
            {
                "ISHASTRA_DATABASE_URL": args.dsn,
                "ISHASTRA_DB": "",
                "ISHASTRA_WORKERS": str(args.workers),
                "ISHASTRA_SKIP_REDIS_INIT": "1",
                "ISHASTRA_RATE_LIMIT_DISABLED": "1",
                "ISHASTRA_LOG_LEVEL": "WARNING",
                "PYTHONPATH": str(ROOT / "src"),
            }
        )

        target = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "http.server",
                str(target_port),
                "--bind",
                "127.0.0.1",
                "--directory",
                str(workspace),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _wait_for_port(target_port)
        server = _start_server(env, api_port, workspace / "server.log")
        server_rss: dict[str, float] = {}
        pg_connections = 0
        jobs: dict = {}

        run_started = time.time()
        try:
            base_url = f"http://127.0.0.1:{api_port}"
            asyncio.run(_wait_health(base_url))
            result = asyncio.run(
                _run_load(
                    base_url=base_url,
                    api_key=env["ISHASTRA_API_KEY"],
                    target=f"http://127.0.0.1:{target_port}/",
                    clients=args.clients,
                    duration=args.duration,
                    assess_rps=args.assess_rps,
                )
            )
            # Read all three before the server is stopped; /proc disappears with it.
            server_rss = _rss_mb(server.pid)
            pg_connections = asyncio.run(_pg_connections(args.dsn))
            jobs = asyncio.run(_pg_job_summary(args.dsn, run_started))
        except Exception:
            log = (workspace / "server.log").read_text(errors="replace")[-4000:]
            print(f"soak failed; server log tail:\n{log}", file=sys.stderr)
            return 1
        finally:
            _stop(server)
            target.terminate()
            target.wait(timeout=5)

        result.update(
            generated_at=datetime.now(UTC).isoformat(),
            configuration={
                "workers": args.workers,
                "clients": args.clients,
                "assess_rps": args.assess_rps,
                "duration_seconds": args.duration,
                "postgres": args.dsn.rsplit("@", 1)[-1],
            },
            server_rss=server_rss,
            pg_connections=pg_connections,
            jobs=jobs,
        )

    payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload)
        print(f"wrote {args.out}", file=sys.stderr)
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
