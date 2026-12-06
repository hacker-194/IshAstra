"""Organization workspaces: a team shares assessments, membership roles gate writes.

An organization is only useful if its members can see the same work. These
tests pin the two properties that make that true: a job bound to an org is
visible to every member, and a ``viewer`` cannot change it.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest
import pytest_asyncio
from fastapi import HTTPException

from ishastra.api.deps import visible_org_ids
from ishastra.api.routers.assessments import require_org_job_access
from ishastra.core import jobs, organizations, store


@pytest.fixture
def temp_db():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as handle:
        path = handle.name
    store.configure(path)
    yield path
    Path(path).unlink(missing_ok=True)
    for suffix in ("-wal", "-shm"):
        Path(path + suffix).unlink(missing_ok=True)
    asyncio.run(store.close_database())


@pytest_asyncio.fixture
async def db(temp_db):
    await store.get_database()
    yield
    await store.close_database()


async def _org_with_job(org_id: str | None = None):
    org = await organizations.create_org(name="Acme Security", slug="acme-security", settings={})
    job = jobs.Job(target="https://acme.example/", profile="web", actor="alice", policy={})
    job.org_id = org.org_id
    await store.save_job(job, tenant="alice")
    return org, job


async def test_org_job_is_shared_with_members_and_hidden_from_outsiders(db):
    org, job = await _org_with_job()

    assert await store.count_jobs(tenant="bob") == 0
    assert await store.count_jobs(tenant="bob", org_ids=[org.org_id]) == 1

    rows = await store.list_jobs(tenant="bob", org_ids=[org.org_id])
    assert [row["id"] for row in rows] == [job.id]
    assert rows[0]["org_id"] == org.org_id

    assert await store.get_job(job.id, tenant="bob") is None
    shared = await store.get_job(job.id, tenant="bob", org_ids=[org.org_id])
    assert shared is not None and shared["org_id"] == org.org_id


async def test_personal_job_stays_private(db):
    job = jobs.Job(target="https://private.example/", profile="web", actor="alice", policy={})
    await store.save_job(job, tenant="alice")

    rows = await store.list_jobs(tenant="bob", org_ids=["org_someone_else"])
    assert rows == []


async def test_viewer_reads_but_cannot_write(db):
    org, job = await _org_with_job()
    await organizations.add_member(org_id=org.org_id, user_id="victor", role="viewer")
    stored = await store.get_job(job.id, tenant="alice")
    assert stored is not None
    viewer = {"tenant_id": "victor"}

    await require_org_job_access(stored, viewer, write=False)

    with pytest.raises(HTTPException) as denied:
        await require_org_job_access(stored, viewer, write=True)
    assert denied.value.status_code == 403


async def test_org_member_may_write(db):
    org, job = await _org_with_job()
    await organizations.add_member(org_id=org.org_id, user_id="maria", role="org_member")
    stored = await store.get_job(job.id, tenant="alice")
    assert stored is not None

    await require_org_job_access(stored, {"tenant_id": "maria"}, write=True)


async def test_submitter_keeps_access_to_their_own_job(db):
    org, job = await _org_with_job()
    stored = await store.get_job(job.id, tenant="alice")
    assert stored is not None

    # The submitter is an org member like anyone else, but never loses their job.
    await require_org_job_access(stored, {"tenant_id": "alice"}, write=True)


async def test_non_member_cannot_reach_an_org_job(db):
    org, job = await _org_with_job()
    stored = await store.get_job(job.id, tenant="alice")
    assert stored is not None

    with pytest.raises(HTTPException) as denied:
        await require_org_job_access(stored, {"tenant_id": "outsider"}, write=False)
    assert denied.value.status_code == 403


async def test_visible_orgs_are_the_memberships_except_for_admins(db):
    org, _ = await _org_with_job()
    await organizations.add_member(org_id=org.org_id, user_id="victor", role="viewer")

    assert await visible_org_ids({"tenant_id": "victor"}) == [org.org_id]
    assert await visible_org_ids({"tenant_id": "admin", "admin": True}) == []
