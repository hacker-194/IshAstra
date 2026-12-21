from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING

from ishastra.core.worker import AssessmentWorker

if TYPE_CHECKING:
    from ishastra.core.k8s_queue import K8sAssessmentQueue
    from ishastra.core.pg_queue import PostgresAssessmentQueue
    from ishastra.core.redis_queue import RedisStreamsAssessmentQueue
    from ishastra.core.sqlite_queue import SQLiteAssessmentQueue

log = logging.getLogger(__name__)


def _default_mode() -> str:
    if os.environ.get("ISHASTRA_ENV", "development").strip().lower() != "production":
        return "inprocess"
    dsn = (os.environ.get("ISHASTRA_DATABASE_URL") or os.environ.get("ISHASTRA_DB") or "").strip()
    return "postgres" if dsn.startswith(("postgresql://", "postgres://")) else "sqlite"


QUEUE_MODE = os.environ.get("ISHASTRA_QUEUE_MODE", _default_mode()).strip().lower()
QUEUE_MODE_K8S_JOBS = "k8s-jobs"
QUEUE_MODE_REDIS_STREAMS = "redis-streams"
QUEUE_MODE_SQLITE = "sqlite"
QUEUE_MODE_POSTGRES = "postgres"
VALID_MODES = (
    "inprocess",
    QUEUE_MODE_REDIS_STREAMS,
    QUEUE_MODE_K8S_JOBS,
    QUEUE_MODE_SQLITE,
    QUEUE_MODE_POSTGRES,
)


def get_assessment_queue(
    *, concurrency: int | None = None, queue_max: int | None = None
) -> (
    AssessmentWorker
    | K8sAssessmentQueue
    | RedisStreamsAssessmentQueue
    | SQLiteAssessmentQueue
    | PostgresAssessmentQueue
):
    if QUEUE_MODE == QUEUE_MODE_REDIS_STREAMS:
        from ishastra.core.redis_queue import get_redis_streams_assessment_queue

        log.info("Using durable Redis Streams assessment queue")
        return get_redis_streams_assessment_queue(concurrency=concurrency, queue_max=queue_max)
    if QUEUE_MODE == QUEUE_MODE_K8S_JOBS:
        from ishastra.core.k8s_queue import get_k8s_assessment_queue

        log.info("Using K8s Jobs-backed assessment queue")
        return get_k8s_assessment_queue(concurrency=concurrency, queue_max=queue_max)
    if QUEUE_MODE == QUEUE_MODE_SQLITE:
        from ishastra.core.sqlite_queue import get_sqlite_assessment_queue

        log.info("Using durable SQLite-backed assessment queue")
        return get_sqlite_assessment_queue(concurrency=concurrency, queue_max=queue_max)
    if QUEUE_MODE == QUEUE_MODE_POSTGRES:
        from ishastra.core.pg_queue import get_postgres_assessment_queue

        log.info("Using durable PostgreSQL assessment queue")
        return get_postgres_assessment_queue(concurrency=concurrency, queue_max=queue_max)
    if QUEUE_MODE not in VALID_MODES:
        raise ValueError(f"ISHASTRA_QUEUE_MODE must be one of {', '.join(VALID_MODES)} (got {QUEUE_MODE!r})")
    log.info("Using in-process assessment queue")
    return AssessmentWorker(concurrency=concurrency, queue_max=queue_max)


_assessment_queue: (
    AssessmentWorker
    | K8sAssessmentQueue
    | RedisStreamsAssessmentQueue
    | SQLiteAssessmentQueue
    | PostgresAssessmentQueue
    | None
) = None


def get_assessment_worker() -> (
    AssessmentWorker
    | K8sAssessmentQueue
    | RedisStreamsAssessmentQueue
    | SQLiteAssessmentQueue
    | PostgresAssessmentQueue
):
    global _assessment_queue
    if _assessment_queue is None:
        from ishastra.config import get_settings

        settings = get_settings()
        _assessment_queue = get_assessment_queue(
            concurrency=settings.workers,
            queue_max=settings.queue_max,
        )
    return _assessment_queue
