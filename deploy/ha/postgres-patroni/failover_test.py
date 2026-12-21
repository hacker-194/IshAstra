#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

COMPOSE_DIR = Path(__file__).resolve().parent
REPO_ROOT = COMPOSE_DIR.parents[2]
COMPOSE = ["docker", "compose", "-p", "ishastra-ha-test", "-f", str(COMPOSE_DIR / "compose.yaml")]


def cluster_url(env: dict[str, str]) -> str:
    return f"http://127.0.0.1:{env.get('HA_API_PORT', '8008')}/cluster"


def build_env() -> dict[str, str]:
    env = os.environ.copy()
    env.setdefault("POSTGRES_PASSWORD", secrets.token_urlsafe(24))
    env.setdefault("ISHASTRA_APP_PASSWORD", secrets.token_urlsafe(24))
    env.setdefault("PATRONI_REPLICATION_PASSWORD", secrets.token_urlsafe(24))
    env.setdefault("PATRONI_ADMIN_PASSWORD", secrets.token_urlsafe(24))
    env.setdefault("HA_WRITE_PORT", "55432")
    env.setdefault("HA_READ_PORT", "55433")
    env.setdefault("HA_API_PORT", "58008")
    return env


def compose(*args: str, env: dict[str, str], check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(COMPOSE + list(args), env=env, text=True, capture_output=True)
    if check and result.returncode != 0:
        raise RuntimeError(
            f"docker compose {' '.join(args)} failed ({result.returncode})\n{result.stdout}\n{result.stderr}"
        )
    return result


def cluster_members(env: dict[str, str]) -> list[dict]:
    try:
        with urllib.request.urlopen(cluster_url(env), timeout=5) as response:
            return json.load(response).get("members", [])
    except (OSError, ValueError, urllib.error.URLError):
        return []


def wait_for_leader(
    env: dict[str, str],
    *,
    previous: str | None = None,
    timeout: float = 120.0,
    require_three: bool = False,
) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        members = cluster_members(env)
        leader = next((m.get("name") for m in members if m.get("role") == "leader"), None)
        if leader and leader != previous and (not require_three or len(members) >= 3):
            return leader
        time.sleep(2)
    raise AssertionError(f"no leader after {timeout:.0f}s (members={cluster_members(env)})")


def connection_ready(env: dict[str, str], timeout: float = 90.0) -> None:
    import asyncio

    import asyncpg

    dsn = app_dsn(env)

    async def probe() -> None:
        conn = await asyncpg.connect(dsn, timeout=3)
        try:
            await conn.fetchval("SELECT 1")
        finally:
            await conn.close()

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            asyncio.run(probe())
            return
        except Exception:
            time.sleep(2)
    raise AssertionError("application role could not connect to the Patroni write endpoint")


def app_dsn(env: dict[str, str]) -> str:
    port = env.get("HA_WRITE_PORT", "5432")
    return "postgresql://ishastra_app:" + env["ISHASTRA_APP_PASSWORD"] + f"@127.0.0.1:{port}/ishastra"


def owner_dsn(env: dict[str, str]) -> str:
    port = env.get("HA_WRITE_PORT", "5432")
    return "postgresql://postgres:" + env["POSTGRES_PASSWORD"] + f"@127.0.0.1:{port}/ishastra"


async def run_migration(dsn: str) -> None:
    from ishastra.core import store

    store.configure(dsn)
    try:
        await store.get_database()
    finally:
        await store.close_database()


async def submit_and_claim(dsn: str) -> None:
    from ishastra.core import store
    from ishastra.core.jobs import Job
    from ishastra.core.pg_queue import PostgresAssessmentQueue

    store.configure(dsn)
    queue = PostgresAssessmentQueue(concurrency=0, queue_max=10, visibility_seconds=2.0, max_attempts=3)
    await queue.start()
    await queue.clear()
    job = Job(
        target="example.com",
        profile="web",
        actor="tenant-ha",
        policy={
            "tenant_id": "tenant-ha",
            "policy_id": "pol-ha",
            "policy_version": 1,
            "authorization_ref": "AUTH-HA",
            "scope_program": "patroni failover test",
            "scope_authorized_by": "Test",
            "scope_include": ["example.com"],
            "scope_allowed_ports": [443],
            "timeout": 1,
        },
    )
    job.id = "job-patroni-failover"
    await queue.submit(job, on_finish=lambda _job: None)
    claimed = await queue._claim_next()
    assert claimed is not None and claimed.id == job.id, "first claim failed"
    second = await queue._claim_next()
    assert second is None, "duplicate claim succeeded while job was running"
    await store.close_database()


async def reclaim_and_complete(dsn: str) -> dict:
    from ishastra.core import store
    from ishastra.core.jobs import JobState
    from ishastra.core.pg_queue import PostgresAssessmentQueue

    store.configure(dsn)
    queue = PostgresAssessmentQueue(concurrency=0, queue_max=10, visibility_seconds=2.0, max_attempts=3)
    await queue.start()
    try:
        reclaimed = None
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            reclaimed = await queue._claim_next()
            if reclaimed is not None:
                break
            await asyncio.sleep(0.5)
        assert reclaimed is not None, "job was lost or not reclaimed after failover"
        assert reclaimed.id == "job-patroni-failover"
        assert await queue._claim_next() is None, "duplicate claim after failover"

        reclaimed.state = JobState.COMPLETED
        await queue._finish(reclaimed)

        db = await store.get_database()
        async with db.transaction() as conn:
            row = await conn.fetchrow(
                "SELECT state, retries FROM ishastra_queue WHERE job_id = $1",
                "job-patroni-failover",
            )
            duplicate_count = await conn.fetchval(
                "SELECT count(*) FROM ishastra_queue WHERE job_id = $1",
                "job-patroni-failover",
            )
            attempts = await conn.fetch(
                "SELECT attempt, state FROM job_attempts WHERE job_id = $1 ORDER BY attempt",
                "job-patroni-failover",
            )
        assert row is not None
        assert row["state"] == "completed", dict(row)
        assert row["retries"] == 2, dict(row)
        assert duplicate_count == 1, duplicate_count
        assert [attempt["state"] for attempt in attempts] == ["orphaned", "completed"], [
            dict(attempt) for attempt in attempts
        ]
        return {
            "job_state": row["state"],
            "retries": row["retries"],
            "rows": duplicate_count,
            "attempts": [dict(attempt) for attempt in attempts],
        }
    finally:
        await store.close_database()
        await queue.shutdown()


def main() -> int:
    env = build_env()
    keep = "--keep" in sys.argv
    old_leader: str | None = None
    new_leader: str | None = None
    try:
        compose(
            "up",
            "-d",
            "--build",
            "etcd-1",
            "etcd-2",
            "etcd-3",
            "patroni-1",
            "patroni-2",
            "patroni-3",
            "haproxy",
            "init-db",
            env=env,
        )
        old_leader = wait_for_leader(env, timeout=180.0, require_three=True)
        print(f"initial leader: {old_leader}", flush=True)
        connection_ready(env)

        dsn = app_dsn(env)
        asyncio.run(run_migration(owner_dsn(env)))
        asyncio.run(submit_and_claim(dsn))
        print("claimed job once before failover", flush=True)

        compose("kill", old_leader, env=env)
        new_leader = wait_for_leader(env, previous=old_leader, timeout=120.0)
        print(f"new leader: {new_leader}", flush=True)
        connection_ready(env)
        time.sleep(3.0)

        result = asyncio.run(reclaim_and_complete(dsn))
        print(json.dumps({"old_leader": old_leader, "new_leader": new_leader, **result}, indent=2))
        return 0
    except Exception:
        compose("logs", "--tail=80", env=env, check=False)
        raise
    finally:
        if not keep:
            compose("down", "-v", env=env, check=False)


if __name__ == "__main__":
    raise SystemExit(main())
