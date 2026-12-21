from __future__ import annotations

import asyncio

import pytest

from ishastra.audit import AuditChain
from ishastra.core import store


@pytest.mark.asyncio
async def test_concurrent_appends_do_not_collide(store_with_scope):
    chain = AuditChain(persistent=True, hmac_key="k" * 32)

    digests = await asyncio.gather(
        *(chain.append_async({"event": f"concurrent-{index}"}) for index in range(12))
    )

    assert len(set(digests)) == 12, "two appends produced the same digest"
    assert await chain.len_async() == 12, "an entry was lost to a sequence conflict"
    ok, reason = await chain.verify_async()
    assert ok, reason


def test_race_detection_covers_both_engines():
    assert store._is_chain_race(RuntimeError("UNIQUE constraint failed: audit_chain.sequence"))
    assert store._is_chain_race(
        RuntimeError('duplicate key value violates unique constraint "audit_chain_pkey"')
    )
    assert store._is_chain_race(RuntimeError("database is locked"))
    assert store._is_chain_race(RuntimeError("could not serialize access due to concurrent update"))
    assert not store._is_chain_race(RuntimeError("no such table: audit_chain"))
