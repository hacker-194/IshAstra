import time
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from ishastra.core import store


class MockRow(dict):
    def __getattr__(self, name: str) -> object:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


def make_mock_pg_db():
    db = MagicMock()
    db.is_postgresql.return_value = True

    advisory_conn = AsyncMock()
    advisory_conn.fetchrow = AsyncMock()
    advisory_conn.execute = AsyncMock(return_value="INSERT 0 1")

    @asynccontextmanager
    async def advisory_lock_ctx(lock_id):
        yield advisory_conn

    db.advisory_lock = advisory_lock_ctx

    txn_conn = AsyncMock()
    txn_conn.fetchrow = AsyncMock()
    txn_conn.fetch = AsyncMock()
    txn_conn.execute = AsyncMock(return_value="DELETE 1")

    @asynccontextmanager
    async def transaction_ctx():
        yield txn_conn

    db.transaction = transaction_ctx

    return db, advisory_conn, txn_conn


def mock_is_pg_connection(conn):
    return hasattr(conn, "fetchrow") and callable(conn.fetchrow)


class TestLeaseFencing:
    @pytest.fixture
    def mock_pg_db(self):
        return make_mock_pg_db()

    @pytest.fixture(autouse=True)
    async def setup_db(self, mock_pg_db):
        db, advisory_conn, txn_conn = mock_pg_db
        with (
            patch("ishastra.core.store.get_database", return_value=db),
            patch("ishastra.core.store._is_postgresql_connection", side_effect=mock_is_pg_connection),
        ):
            yield db, advisory_conn, txn_conn

    async def test_try_acquire_lease_sets_fencing_token(self, setup_db):
        db, advisory_conn, txn_conn = setup_db
        advisory_conn.fetchrow.return_value = None

        lease = await store.try_acquire_lease("test-lease", "holder-1", ttl_seconds=30.0)

        assert lease is not None
        assert lease.acquired
        assert lease.fencing_token == 1
        assert lease.name == "test-lease"
        assert lease.holder == "holder-1"

    async def test_try_acquire_lease_renews_and_increments_token(self, setup_db):
        db, advisory_conn, txn_conn = setup_db

        advisory_conn.fetchrow.return_value = None
        lease1 = await store.try_acquire_lease("test-lease", "holder-1", ttl_seconds=30.0)
        assert lease1.fencing_token == 1

        advisory_conn.fetchrow.return_value = MockRow(
            {"holder": "holder-1", "expires_at": time.time() + 10, "fencing_token": 1}
        )
        lease2 = await store.try_acquire_lease("test-lease", "holder-1", ttl_seconds=30.0)
        assert lease2.fencing_token == 2

    async def test_try_acquire_lease_new_holder_after_expiry_resets_token(self, setup_db):
        db, advisory_conn, txn_conn = setup_db

        advisory_conn.fetchrow.return_value = MockRow(
            {"holder": "holder-1", "expires_at": time.time() - 10, "fencing_token": 5}
        )
        lease = await store.try_acquire_lease("test-lease", "holder-2", ttl_seconds=30.0)
        assert lease.fencing_token == 1
        assert lease.holder == "holder-2"

    async def test_try_acquire_lease_denied_when_held_by_other(self, setup_db):
        db, advisory_conn, txn_conn = setup_db
        advisory_conn.fetchrow.return_value = MockRow(
            {"holder": "holder-1", "expires_at": time.time() + 10, "fencing_token": 1}
        )

        lease = await store.try_acquire_lease("test-lease", "holder-2", ttl_seconds=30.0)
        assert lease is None

    async def test_renew_lease_increments_fencing_token(self, setup_db):
        db, advisory_conn, txn_conn = setup_db
        txn_conn.fetchrow.return_value = MockRow({"fencing_token": 4})

        renewed, new_token = await store.renew_lease("test-lease", "holder-1", ttl_seconds=30.0)

        assert renewed is True
        assert new_token == 4

    async def test_renew_lease_fails_with_stale_token(self, setup_db):
        db, advisory_conn, txn_conn = setup_db
        txn_conn.fetchrow.return_value = None

        renewed, new_token = await store.renew_lease("test-lease", "holder-1", ttl_seconds=30.0)

        assert renewed is False
        assert new_token == 0

    async def test_release_lease_requires_matching_token(self, setup_db):
        db, advisory_conn, txn_conn = setup_db

        txn_conn.execute.return_value = "DELETE 1"
        released = await store.release_lease("test-lease", "holder-1", fencing_token=5)
        assert released is True

        txn_conn.execute.return_value = "DELETE 0"
        released = await store.release_lease("test-lease", "holder-1", fencing_token=3)
        assert released is False

    async def test_release_lease_without_token_works(self, setup_db):
        db, advisory_conn, txn_conn = setup_db
        txn_conn.execute.return_value = "DELETE 1"

        released = await store.release_lease("test-lease", "holder-1")
        assert released is True

    async def test_get_lease_holder_returns_token(self, setup_db):
        db, advisory_conn, txn_conn = setup_db
        txn_conn.fetchrow.return_value = MockRow({"holder": "holder-1", "fencing_token": 7})

        holder, token = await store.get_lease_holder("test-lease")

        assert holder == "holder-1"
        assert token == 7

    async def test_get_lease_holder_returns_none_for_missing(self, setup_db):
        db, advisory_conn, txn_conn = setup_db
        txn_conn.fetchrow.return_value = None

        holder, token = await store.get_lease_holder("nonexistent")

        assert holder is None
        assert token == 0

    async def test_list_active_leases_includes_token(self, setup_db):
        db, advisory_conn, txn_conn = setup_db
        txn_conn.fetch.return_value = [
            MockRow(
                {
                    "name": "lease1",
                    "holder": "holder-1",
                    "category": "scheduler",
                    "lock_id": 123,
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 30,
                    "ttl_seconds": 30.0,
                    "fencing_token": 3,
                }
            )
        ]

        leases = await store.list_active_leases()

        assert len(leases) == 1
        assert leases[0]["fencing_token"] == 3


class TestLeaseFencingFailover:
    @pytest.fixture
    def mock_pg_db(self):
        return make_mock_pg_db()

    async def test_failover_after_expiry_allows_new_holder(self, mock_pg_db):
        db, advisory_conn, txn_conn = mock_pg_db
        with (
            patch("ishastra.core.store.get_database", return_value=db),
            patch("ishastra.core.store._is_postgresql_connection", side_effect=mock_is_pg_connection),
        ):
            advisory_conn.fetchrow.return_value = MockRow(
                {"holder": "holder-1", "expires_at": time.time() - 5, "fencing_token": 10}
            )

            lease = await store.try_acquire_lease("scheduler", "holder-2", ttl_seconds=30.0)

            assert lease is not None
            assert lease.holder == "holder-2"
            assert lease.fencing_token == 1

    async def test_stale_holder_cannot_renew_after_failover(self, mock_pg_db):
        db, advisory_conn, txn_conn = mock_pg_db
        with (
            patch("ishastra.core.store.get_database", return_value=db),
            patch("ishastra.core.store._is_postgresql_connection", side_effect=mock_is_pg_connection),
        ):
            advisory_conn.fetchrow.return_value = MockRow(
                {"holder": "holder-2", "expires_at": time.time() + 20, "fencing_token": 1}
            )

            lease = await store.try_acquire_lease("scheduler", "holder-1", ttl_seconds=30.0)
            assert lease is None

    async def test_stale_holder_cannot_release_after_failover(self, mock_pg_db):
        db, advisory_conn, txn_conn = mock_pg_db
        with (
            patch("ishastra.core.store.get_database", return_value=db),
            patch("ishastra.core.store._is_postgresql_connection", side_effect=mock_is_pg_connection),
        ):
            txn_conn.execute.return_value = "DELETE 0"

            released = await store.release_lease("scheduler", "holder-1", fencing_token=5)
            assert released is False

    async def test_new_holder_can_release_with_correct_token(self, mock_pg_db):
        db, advisory_conn, txn_conn = mock_pg_db
        with (
            patch("ishastra.core.store.get_database", return_value=db),
            patch("ishastra.core.store._is_postgresql_connection", side_effect=mock_is_pg_connection),
        ):
            txn_conn.execute.return_value = "DELETE 1"

            released = await store.release_lease("scheduler", "holder-2", fencing_token=1)
            assert released is True


class TestLeaseFencingConcurrency:
    @pytest.fixture
    def mock_pg_db(self):
        return make_mock_pg_db()

    async def test_concurrent_acquire_only_one_succeeds(self, mock_pg_db):
        db, advisory_conn, txn_conn = mock_pg_db
        with (
            patch("ishastra.core.store.get_database", return_value=db),
            patch("ishastra.core.store._is_postgresql_connection", side_effect=mock_is_pg_connection),
        ):
            call_count = 0

            async def mock_fetchrow(*args, **kwargs):
                nonlocal call_count
                call_count += 1
                if call_count == 1:
                    return None
                return MockRow({"holder": "holder-1", "expires_at": time.time() + 30, "fencing_token": 1})

            advisory_conn.fetchrow.side_effect = mock_fetchrow

            lease1 = await store.try_acquire_lease("test", "holder-1", ttl_seconds=30.0)
            lease2 = await store.try_acquire_lease("test", "holder-2", ttl_seconds=30.0)

            assert lease1 is not None
            assert lease1.acquired
            assert lease1.fencing_token == 1
            assert lease2 is None

    async def test_token_monotonic_increments(self, mock_pg_db):
        db, advisory_conn, txn_conn = mock_pg_db
        with (
            patch("ishastra.core.store.get_database", return_value=db),
            patch("ishastra.core.store._is_postgresql_connection", side_effect=mock_is_pg_connection),
        ):
            call_count = 0

            async def mock_fetchrow(*args, **kwargs):
                nonlocal call_count
                if call_count == 0:
                    call_count += 1
                    return None
                current_token = call_count
                call_count += 1
                return MockRow(
                    {"holder": "holder-1", "expires_at": time.time() + 10, "fencing_token": current_token}
                )

            advisory_conn.fetchrow.side_effect = mock_fetchrow

            lease1 = await store.try_acquire_lease("test", "holder-1", ttl_seconds=30.0)
            assert lease1.fencing_token == 1

            lease2 = await store.try_acquire_lease("test", "holder-1", ttl_seconds=30.0)
            assert lease2.fencing_token == 2

            lease3 = await store.try_acquire_lease("test", "holder-1", ttl_seconds=30.0)
            assert lease3.fencing_token == 3


class TestLeaseFencingSQLite:
    async def test_sqlite_returns_lease_without_token(self):
        db = MagicMock()
        db.is_postgresql.return_value = False

        with patch("ishastra.core.store.get_database", return_value=db):
            lease = await store.try_acquire_lease("test-lease", "holder-1", ttl_seconds=30.0)

            assert lease is not None
            assert lease.acquired
            assert lease.fencing_token == 0

    async def test_sqlite_renew_returns_true(self):
        db = MagicMock()
        db.is_postgresql.return_value = False

        with patch("ishastra.core.store.get_database", return_value=db):
            renewed, token = await store.renew_lease("test-lease", "holder-1", ttl_seconds=30.0)
            assert renewed is True
            assert token == 0

    async def test_sqlite_release_returns_true(self):
        db = MagicMock()
        db.is_postgresql.return_value = False

        with patch("ishastra.core.store.get_database", return_value=db):
            released = await store.release_lease("test-lease", "holder-1", fencing_token=5)
            assert released is True

    async def test_sqlite_get_lease_holder_returns_none(self):
        db = MagicMock()
        db.is_postgresql.return_value = False

        with patch("ishastra.core.store.get_database", return_value=db):
            holder, token = await store.get_lease_holder("test-lease")
            assert holder is None
            assert token == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
