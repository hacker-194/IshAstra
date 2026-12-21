from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import threading
import time
from collections.abc import Callable
from typing import Any

import redis as redis_lib

from ishastra.config import get_settings
from ishastra.core import jobs as jobs_module
from ishastra.core import store
from ishastra.core.jobs import Job, JobState
from ishastra.core.sqlite_queue import _job_from_row
from ishastra.core.worker import AssessmentQueueFull

log = logging.getLogger(__name__)

DEFAULT_STREAM = "ishastra:assessments"
DEFAULT_GROUP = "ishastra-workers"


DEFAULT_VISIBILITY_SECONDS = 7200.0

_TERMINAL_STATES = {
    JobState.COMPLETED.value,
    JobState.PARTIAL.value,
    JobState.FAILED.value,
    JobState.CANCELLED.value,
}


class RedisStreamsAssessmentQueue:
    def __init__(
        self,
        *,
        concurrency: int | None = None,
        queue_max: int | None = None,
        redis_client: Any = None,
        stream: str | None = None,
        group: str | None = None,
        visibility_seconds: float | None = None,
    ) -> None:
        settings = get_settings()
        self.concurrency = concurrency if concurrency is not None else settings.workers
        self.queue_max = queue_max if queue_max is not None else settings.queue_max
        self.stream = stream or os.environ.get("ISHASTRA_REDIS_QUEUE_STREAM", DEFAULT_STREAM)
        self.group = group or os.environ.get("ISHASTRA_REDIS_QUEUE_GROUP", DEFAULT_GROUP)
        self.visibility_seconds = float(
            visibility_seconds
            if visibility_seconds is not None
            else os.environ.get("ISHASTRA_REDIS_QUEUE_VISIBILITY_SECONDS", DEFAULT_VISIBILITY_SECONDS)
        )

        self.redis: Any = redis_client or redis_lib.Redis.from_url(settings.redis_url, decode_responses=True)
        self._active: dict[str, Job] = {}
        self._on_finish: dict[str, Callable[[Job], None]] = {}
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._stopping = threading.Event()
        self._started = False
        self._start_lock = threading.Lock()
        self.name = f"ishastra-redis-worker-{os.getpid()}-{id(self) & 0xFFFF:x}"

    async def start(self) -> None:
        with self._start_lock:
            if self._started:
                return
            self._started = True
            try:
                self.redis.xgroup_create(self.stream, self.group, id="0", mkstream=True)
            except redis_lib.ResponseError as exc:
                if "BUSYGROUP" not in str(exc):
                    self._started = False
                    raise

            await store.fail_running()
            for job_id, tenant in await store.list_queued_jobs():
                self._enqueue(job_id, tenant)
            for index in range(self.concurrency):
                thread = threading.Thread(
                    target=self._thread_entry,
                    name=f"ishastra-redis-worker-{index}",
                    daemon=True,
                )
                thread.start()
                self._threads.append(thread)
            self._publish_occupancy()

    def _enqueue(self, job_id: str, tenant: str) -> None:
        self.redis.xadd(self.stream, {"job_id": job_id, "tenant": tenant})

    async def submit(self, job: Job, on_finish: Callable[[Job], None]) -> None:
        await self.start()
        try:
            depth = int(self.redis.xlen(self.stream))
        except redis_lib.RedisError:
            depth = 0
        if depth >= self.queue_max:
            raise AssessmentQueueFull(f"assessment queue is full ({self.queue_max} waiting)")

        with self._lock:
            self._active[job.id] = job
            self._on_finish[job.id] = on_finish
        try:
            await store.save_job(job, tenant=job.actor)
            self._enqueue(job.id, job.actor)
        except Exception:
            with self._lock:
                self._active.pop(job.id, None)
                self._on_finish.pop(job.id, None)
            raise
        self._publish_occupancy()

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            job = self._active.get(job_id)
        if job is None:
            return False
        job.cancel()
        return True

    def cancel_for_policy(self, policy_id: str) -> int:
        with self._lock:
            targets = [
                job for job in self._active.values() if (job.policy or {}).get("policy_id") == policy_id
            ]
        for job in targets:
            job.cancel()
        return len(targets)

    async def shutdown(self, timeout: float = 10.0) -> None:
        with self._start_lock:
            if not self._started:
                return
            self._started = False
        self._stopping.set()
        with self._lock:
            running = list(self._active.values())
        for job in running:
            job.cancel()
        deadline = time.monotonic() + timeout
        for thread in self._threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in self._threads):
            log.warning("redis queue threads still running after %.0fs shutdown", timeout)
        self._threads.clear()
        with self._lock:
            self._active.clear()
            self._on_finish.clear()
        self._stopping.clear()
        self._publish_occupancy()

    def _publish_occupancy(self) -> None:
        from ishastra import metrics

        with self._lock:
            active = len(self._active)
        try:
            depth = int(self.redis.xlen(self.stream))
        except redis_lib.RedisError:
            return
        metrics.record_queue_depth(depth, "redis-streams")
        metrics.record_worker_occupancy(self.concurrency, max(0, active - depth), "redis-streams")

    def _thread_entry(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            self._consume(loop)
        finally:
            with contextlib.suppress(Exception):
                loop.close()
            asyncio.set_event_loop(None)

    def _consume(self, loop: asyncio.AbstractEventLoop) -> None:
        consumer = f"{self.name}-{threading.get_ident()}"
        last_reclaim = 0.0
        while not self._stopping.is_set():
            try:
                batches = self.redis.xreadgroup(self.group, consumer, {self.stream: ">"}, count=1, block=1000)
            except (redis_lib.ConnectionError, redis_lib.TimeoutError):
                log.warning("redis queue unavailable; retrying in 5s")
                self._stopping.wait(5.0)
                continue
            handled = 0
            for _stream, messages in batches or []:
                for message_id, fields in messages:
                    self._handle(loop, message_id, fields, consumer)
                    handled += 1
            if handled:
                self._publish_occupancy()
                continue
            if time.monotonic() - last_reclaim >= 30.0:
                last_reclaim = time.monotonic()
                self._reclaim(loop, consumer)

    def _reclaim(self, loop: asyncio.AbstractEventLoop, consumer: str) -> None:
        try:
            claimed = self.redis.xautoclaim(
                self.stream,
                self.group,
                consumer,
                min_idle_time=int(self.visibility_seconds * 1000),
                start_id="0-0",
                count=10,
            )
            messages = claimed[1]
        except redis_lib.ResponseError:
            return
        for message_id, fields in messages:
            self._handle(loop, message_id, fields, consumer)

    def _handle(
        self,
        loop: asyncio.AbstractEventLoop,
        message_id: str,
        fields: dict[str, str] | None,
        consumer: str,
    ) -> None:
        job_id = (fields or {}).get("job_id", "")
        tenant = (fields or {}).get("tenant", "")
        if not job_id or not tenant:
            log.warning("dropping malformed queue entry %s", message_id)
            self.redis.xack(self.stream, self.group, message_id)
            self.redis.xdel(self.stream, message_id)
            return
        try:
            self._run(loop, job_id, tenant, consumer)
        except Exception:
            log.exception("queue entry %s failed outside the job", message_id)
        finally:
            self.redis.xack(self.stream, self.group, message_id)
            self.redis.xdel(self.stream, message_id)
            with self._lock:
                self._on_finish.pop(job_id, None)
                self._active.pop(job_id, None)

    def _run(
        self,
        loop: asyncio.AbstractEventLoop,
        job_id: str,
        tenant: str,
        consumer: str,
    ) -> None:
        row = loop.run_until_complete(store.get_job(job_id, tenant=tenant))
        if row is None:
            log.warning("job %s is gone; dropping its queue entry", job_id)
            return
        if row["state"] in _TERMINAL_STATES:
            log.info("job %s already finished (%s); dropping its queue entry", job_id, row["state"])
            return

        job = _job_from_row(row)
        with self._lock:
            self._active[job.id] = job
            on_finish = self._on_finish.get(job.id)

        if not loop.run_until_complete(store.claim_job(job.id, tenant=tenant, worker=consumer)):
            log.info("job %s was claimed by another consumer; skipping", job_id)
            return

        job.attempts = int(row.get("attempts") or 0) + 1
        job.worker_id = consumer
        from ishastra import metrics

        created = row.get("created_at") or time.time()
        metrics.observe_job_queue(job.profile, time.time() - created)
        try:
            jobs_module.execute(job)
        except Exception as exc:
            log.exception("assessment %s crashed", job.id)
            job.state = JobState.FAILED
            job.error = f"internal error: {type(exc).__name__}"
            job.finished_at = time.time()

        audit_chain_entry = jobs_module.audit_entry(job)
        audit_hmac_key = get_settings().audit_hmac_key
        try:
            loop.run_until_complete(
                store.save_job(
                    job,
                    tenant=tenant,
                    audit_chain_entry=audit_chain_entry,
                    audit_hmac_key=audit_hmac_key,
                )
            )
        except Exception:
            log.exception("failed to persist job %s", job.id)

        if on_finish is not None:
            try:
                on_finish(job)
            except Exception:
                log.exception("final save failed for %s", job.id)


def get_redis_streams_assessment_queue(
    *, concurrency: int | None = None, queue_max: int | None = None
) -> RedisStreamsAssessmentQueue:
    return RedisStreamsAssessmentQueue(concurrency=concurrency, queue_max=queue_max)
