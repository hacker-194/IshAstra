from __future__ import annotations

import asyncio
import time
from unittest.mock import patch

from ishastra.retention import RetentionWorker, prune


class TestPruneFunction:
    def test_prune_zero_days(self):
        result = prune(0)
        assert result == {"jobs": 0, "audit_entries": 0}

        result = prune(-1)
        assert result == {"jobs": 0, "audit_entries": 0}

    def test_prune_with_now_parameter(self):

        fixed_now = 1700000000.0
        result = prune(1, now=fixed_now)

        assert "jobs" in result
        assert "audit_entries" in result


class TestRetentionWorker:
    def test_retention_worker_creation(self):
        worker = RetentionWorker(days=30)
        assert worker.days == 30
        assert worker._thread is None

    def test_retention_worker_disabled(self):
        worker = RetentionWorker(days=0)
        worker.start()
        assert worker._thread is None

    def test_retention_worker_start_stop(self):
        worker = RetentionWorker(days=1)
        worker.start()
        assert worker._thread is not None
        assert worker._thread.is_alive()
        worker.shutdown(timeout=1.0)
        assert worker._thread is None

    def test_retention_worker_double_start(self):
        worker = RetentionWorker(days=1)
        worker.start()
        first_thread = worker._thread
        worker.start()
        assert worker._thread is first_thread
        worker.shutdown(timeout=1.0)

    @patch("ishastra.retention.store")
    @patch("ishastra.retention._prune_async")
    def test_retention_worker_loop(self, mock_prune_async, mock_store):
        mock_prune_async.return_value = (5, 3)
        mock_store.vacuum = lambda: None
        mock_store._run_async = lambda coro: asyncio.run(coro)

        worker = RetentionWorker(days=1)
        worker.start()

        time.sleep(0.2)

        worker.shutdown(timeout=1.0)

        assert mock_prune_async.called
