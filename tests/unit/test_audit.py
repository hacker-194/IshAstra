import asyncio
import tempfile
from pathlib import Path

import pytest

from ishastra.audit import GENESIS_HASH, AuditChain, AuditLog
from ishastra.core import store


@pytest.fixture
def temp_db():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        path = f.name
    store.configure(path)
    yield path
    Path(path).unlink(missing_ok=True)

    for suffix in ("-wal", "-shm"):
        Path(path + suffix).unlink(missing_ok=True)

    asyncio.run(store.reset_database())


class TestTenantContext:
    async def test_persistence_sets_tenant_for_rls(self, temp_db, monkeypatch):
        from ishastra.core.jobs import Job, JobState

        db = await store.get_database()
        tenants: list[str | None] = []

        class RecordingDb:
            def __getattr__(self, name):
                return getattr(db, name)

            def transaction_with_tenant(self, tenant_id):
                tenants.append(tenant_id)
                return db.transaction_with_tenant(tenant_id)

        async def fake_get_database():
            return RecordingDb()

        monkeypatch.setattr(store, "get_database", fake_get_database)
        await AuditLog(persistent=True).record_async({"event": "e", "tenant": "tenant-a"})
        await AuditChain(persistent=True).append_async({"event": "e", "tenant": "tenant-a"})
        job = Job(target="https://example.com", profile="web", actor="tenant-a", policy={})
        job.state = JobState.COMPLETED
        await store.save_job(job, tenant="tenant-a")
        assert tenants == ["tenant-a", "tenant-a", "tenant-a"]


class TestAuditLog:
    def test_audit_log_creation(self):
        log = AuditLog(max_entries=100)
        assert log._max == 100
        assert log._persistent is False

    def test_audit_log_record_and_entries(self):
        log = AuditLog(max_entries=100)
        log.record({"event": "test", "data": "value"})
        log.record({"event": "test2", "data": "value2"})
        entries = log.entries()
        assert len(entries) == 2
        assert entries[0]["event"] == "test"
        assert entries[1]["event"] == "test2"

    def test_audit_log_max_entries_limit(self):
        log = AuditLog(max_entries=3)
        for i in range(5):
            log.record({"event": f"test{i}"})
        entries = log.entries()
        assert len(entries) == 3
        assert entries[0]["event"] == "test2"
        assert entries[2]["event"] == "test4"

    def test_audit_log_redacts_credentials(self):
        log = AuditLog(max_entries=100)
        log.record(
            {
                "event": "api_call",
                "api_key": "secret123",
                "password": "pass123",
                "token": "token123",
            }
        )
        entries = log.entries()
        assert "secret123" not in str(entries)
        assert "pass123" not in str(entries)
        assert "token123" not in str(entries)

    def test_audit_log_tenant_filtering(self):
        log = AuditLog(max_entries=100)
        log.record({"event": "test", "tenant": "tenant-a"})
        log.record({"event": "test", "tenant": "tenant-b"})
        log.record({"event": "test", "tenant": "tenant-a"})
        all_entries = log.entries(tenant=None)
        tenant_a = log.entries(tenant="tenant-a")
        tenant_b = log.entries(tenant="tenant-b")
        assert len(all_entries) == 3
        assert len(tenant_a) == 2
        assert len(tenant_b) == 1

    def test_audit_log_persistent_mode_load(self, temp_db):
        log = AuditLog(max_entries=100, persistent=True)
        log.load()
        assert list(log._entries) == []


class TestAuditLogAsync:
    @pytest.mark.asyncio
    async def test_audit_log_async_record_and_load(self):
        log = AuditLog(max_entries=100, persistent=False)
        await log.record_async({"event": "async_test", "value": 42})
        entries = log.entries()
        assert len(entries) == 1
        assert entries[0]["event"] == "async_test"
        assert entries[0]["value"] == 42

    @pytest.mark.asyncio
    async def test_audit_log_load_async(self, temp_db):
        log = AuditLog(max_entries=100, persistent=True)
        await log.load_async()
        assert list(log._entries) == []


class TestAuditChain:
    def test_audit_chain_creation(self):
        chain = AuditChain(persistent=False)
        assert chain._persistent is False
        assert chain._entries == []

    def test_audit_chain_append(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        digest1 = chain.append({"event": "test1"})
        digest2 = chain.append({"event": "test2"})
        assert len(chain._entries) == 2
        assert digest1 != digest2

        assert chain._entries[1]["previous_hash"] == digest1

    def test_audit_chain_genesis_hash(self):
        chain = AuditChain(persistent=False)
        _ = chain.append({"event": "first"})
        assert chain._entries[0]["previous_hash"] == GENESIS_HASH
        assert chain._entries[0]["sequence"] == 1

    def test_audit_chain_verify_valid(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        chain.append({"event": "test1"})
        chain.append({"event": "test2"})
        chain.append({"event": "test3"})
        ok, reason = chain.verify()
        assert ok is True
        assert reason is None

    def test_audit_chain_verify_detects_tampering(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        chain.append({"event": "test1"})
        chain.append({"event": "test2"})

        chain._entries[0]["event"] = "tampered"
        ok, reason = chain.verify()
        assert ok is False
        assert "Hash mismatch" in reason

    def test_audit_chain_verify_detects_sequence_gap(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        chain.append({"event": "test1"})
        chain.append({"event": "test2"})

        chain._entries[1]["sequence"] = 5
        ok, reason = chain.verify()
        assert ok is False
        assert "expected sequence" in reason

    def test_audit_chain_verify_detects_prev_hash_mismatch(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        chain.append({"event": "test1"})
        chain.append({"event": "test2"})

        chain._entries[1]["previous_hash"] = "wrong_hash"
        ok, reason = chain.verify()
        assert ok is False
        assert "prev hash mismatch" in reason

    def test_audit_chain_without_hmac(self):
        chain = AuditChain(persistent=False)
        digest1 = chain.append({"event": "test1"})
        digest2 = chain.append({"event": "test2"})
        ok, reason = chain.verify()
        assert ok is True

        assert digest1 != digest2

    def test_audit_chain_len(self):
        chain = AuditChain(persistent=False)
        assert len(chain) == 0
        chain.append({"event": "test1"})
        assert len(chain) == 1
        chain.append({"event": "test2"})
        assert len(chain) == 2

    @pytest.mark.asyncio
    async def test_audit_chain_append_async(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        await chain.append_async({"event": "async_test"})
        assert len(chain._entries) == 1
        assert chain._entries[0]["event"] == "async_test"

    @pytest.mark.asyncio
    async def test_audit_chain_verify_async(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        await chain.append_async({"event": "test1"})
        await chain.append_async({"event": "test2"})
        ok, reason = await chain.verify_async()
        assert ok is True
        assert reason is None

    @pytest.mark.asyncio
    async def test_audit_chain_len_async(self):
        chain = AuditChain(persistent=False)
        assert await chain.len_async() == 0
        await chain.append_async({"event": "test1"})
        assert await chain.len_async() == 1


class TestAuditChainCachedVerify:
    def test_verify_cached_first_call(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        chain.append({"event": "test1"})
        chain.append({"event": "test2"})
        ok, reason = chain.verify_cached(max_age=30.0)
        assert ok is True

    def test_verify_cached_subsequent_calls(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        chain.append({"event": "test1"})
        ok1, _ = chain.verify_cached(max_age=30.0)
        ok2, _ = chain.verify_cached(max_age=30.0)
        ok3, _ = chain.verify_cached(max_age=30.0)
        assert ok1 is True
        assert ok2 is True
        assert ok3 is True

    def test_verify_cached_failed_not_cached(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        chain.append({"event": "test1"})
        chain.append({"event": "test2"})

        chain._entries[0]["event"] = "tampered"
        ok1, _ = chain.verify_cached(max_age=30.0)
        assert ok1 is False

        chain._entries[0]["event"] = "test1"
        ok2, _ = chain.verify_cached(max_age=30.0)
        assert ok2 is True

    @pytest.mark.asyncio
    async def test_verify_cached_async(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        await chain.append_async({"event": "test1"})
        ok1, _ = await chain.verify_cached_async(max_age=30.0)
        ok2, _ = await chain.verify_cached_async(max_age=30.0)
        assert ok1 is True
        assert ok2 is True


class TestAuditChainSerialization:
    def test_chain_entries_property(self):
        chain = AuditChain(persistent=False)
        chain.append({"event": "test1"})
        entries = chain.entries
        assert len(entries) == 1
        assert entries[0]["event"] == "test1"

        entries.append({"event": "fake"})
        assert len(chain._entries) == 1

    def test_chain_iter_entries(self):
        chain = AuditChain(persistent=False, hmac_key="test-key")
        chain.append({"event": "test1"})
        chain.append({"event": "test2"})
        entries = list(chain._iter_entries())
        assert len(entries) == 2
        seq, prev, digest, body = entries[0]
        assert seq == 1
        assert prev == GENESIS_HASH
        assert body["event"] == "test1"


class TestAuditRedaction:
    def test_chain_redacts_on_append(self):
        chain = AuditChain(persistent=False)
        chain.append(
            {
                "event": "api_call",
                "api_key": "secret123",
                "password": "pass123",
            }
        )

        entry = chain._entries[0]
        assert "secret123" not in str(entry)
        assert "pass123" not in str(entry)

        ok, _ = chain.verify()
        assert ok is True
