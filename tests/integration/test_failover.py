from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import subprocess
import sys
import textwrap
import time
from unittest.mock import AsyncMock, MagicMock

import pytest

from ishastra.core import store
from ishastra.core.jobs import Job, JobState
from ishastra.core.pg_queue import PostgresAssessmentQueue
from ishastra.core.scheduler import SCHEDULER_LEASE_NAME, Scheduler

DSN = os.environ.get("ISHASTRA_TEST_PG_DSN")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DSN, reason="ISHASTRA_TEST_PG_DSN not set"),
]


@pytest.fixture
async def pg_db():
    previous = store.current_path()
    store.configure(DSN)
    db = await store.get_database()
    assert db.is_postgresql()
    async with db.transaction() as conn:
        await conn.execute("DELETE FROM distributed_leases WHERE name = $1", SCHEDULER_LEASE_NAME)
    try:
        yield db
    finally:
        await store.close_database()
        store.configure(previous)


def _scheduler(holder: str) -> Scheduler:
    scheduler = Scheduler(
        audit_chain=MagicMock(),
        monitor=MagicMock(),
        settings=MagicMock(),
        lease_ttl=1.0,
        lease_renewal_interval=0.1,
    )
    scheduler._holder_id = holder
    scheduler._load_schedules = AsyncMock()
    scheduler._setup_scheduler = AsyncMock()
    scheduler._schedule_all = AsyncMock()
    scheduler._stop_scheduled_jobs = AsyncMock()
    return scheduler


async def test_scheduler_standby_takes_over_after_leader_stops(pg_db) -> None:
    leader = _scheduler("failover-leader")
    standby = _scheduler("failover-standby")
    try:
        await leader.initialize()
        await standby.initialize()

        holder, _ = await store.get_lease_holder(SCHEDULER_LEASE_NAME)
        assert holder == "failover-leader"
        assert leader._scheduler_lease is not None and leader._scheduler_lease.acquired
        assert standby._scheduler_lease is None or not standby._scheduler_lease.acquired

        assert leader._leadership_task is not None
        leader._leadership_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await leader._leadership_task
        leader._leadership_task = None

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            holder, _ = await store.get_lease_holder(SCHEDULER_LEASE_NAME)
            if holder == "failover-standby":
                break
            await asyncio.sleep(0.05)

        assert holder == "failover-standby"
        assert standby._scheduler_lease is not None and standby._scheduler_lease.acquired
        assert standby._schedule_all.await_count >= 1

        assert await store.renew_lease(SCHEDULER_LEASE_NAME, "failover-leader", ttl_seconds=1.0) == (
            False,
            0,
        )
        assert (
            await store.release_lease(
                SCHEDULER_LEASE_NAME,
                "failover-leader",
                fencing_token=leader._scheduler_lease.fencing_token,
            )
            is False
        )
        holder, _ = await store.get_lease_holder(SCHEDULER_LEASE_NAME)
        assert holder == "failover-standby"
    finally:
        await standby.stop()
        await leader.stop()


_CHILD_CLAIM = textwrap.dedent(
    """
    import asyncio
    import sys

    from ishastra.core import store
    from ishastra.core.pg_queue import PostgresAssessmentQueue

    async def main() -> int:
        store.configure(sys.argv[1])
        try:
            queue = PostgresAssessmentQueue(
                concurrency=0, queue_max=2, visibility_seconds=2.0, max_attempts=2
            )
            await queue.start()
            job = await queue._claim_next()
            if job is None:
                print("NO_CLAIM", flush=True)
                return 2
            print(f"CLAIMED {job.id}", flush=True)
            await asyncio.sleep(60)
            return 0
        finally:
            await store.close_database()

    raise SystemExit(asyncio.run(main()))
    """
)


def _job(job_id: str) -> Job:
    job = Job(
        target="example.com",
        profile="web",
        actor="tenant-a",
        policy={
            "tenant_id": "tenant-a",
            "policy_id": "pol-failover",
            "policy_version": 1,
            "authorization_ref": "AUTH-FAILOVER",
            "scope_program": "failover test",
            "scope_authorized_by": "Test",
            "scope_include": ["example.com"],
            "scope_allowed_ports": [443],
            "timeout": 1,
        },
    )
    job.id = job_id
    return job


async def test_killed_worker_job_is_reclaimed(pg_db) -> None:
    queue = PostgresAssessmentQueue(concurrency=0, queue_max=2, visibility_seconds=2.0, max_attempts=2)
    await queue.start()
    await queue.clear()
    child = None
    try:
        await queue.submit(_job("job-failover"), on_finish=lambda job: None)
        child = subprocess.Popen(
            [sys.executable, "-c", _CHILD_CLAIM, DSN],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert child.stdout is not None and child.stderr is not None
        line = child.stdout.readline().strip()
        assert line == "CLAIMED job-failover", child.stderr.read()
        child.send_signal(signal.SIGKILL)
        child.wait(timeout=5)

        reclaimed = None
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            reclaimed = await queue._claim_next()
            if reclaimed is not None:
                break
            await asyncio.sleep(0.2)
        assert reclaimed is not None
        assert reclaimed.id == "job-failover"

        reclaimed.state = JobState.COMPLETED
        await queue._finish(reclaimed)

        db = await store.get_database()
        async with db.transaction() as conn:
            row = await conn.fetchrow("SELECT * FROM ishastra_queue WHERE job_id = $1", "job-failover")
            attempts = await conn.fetch(
                "SELECT attempt, state FROM job_attempts WHERE job_id = $1 ORDER BY attempt",
                "job-failover",
            )
        assert row["state"] == "completed"
        assert row["retries"] == 2
        assert [attempt["state"] for attempt in attempts] == ["orphaned", "completed"]
    finally:
        if child is not None and child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        await queue.clear()
        await queue.shutdown()
