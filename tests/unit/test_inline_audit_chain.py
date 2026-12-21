from __future__ import annotations

import time

import pytest

from ishastra.api.routers.assessments import record_job
from ishastra.api.schemas import AssessResponse
from ishastra.core import store
from ishastra.core.findings import Finding
from ishastra.core.jobs import Job, JobState

TENANT = {"tenant_id": "admin", "tier": "unlimited", "admin": True, "record": {}}


def _inline_job() -> Job:
    job = Job(target="http://127.0.0.1:8000/", profile="web", actor="admin", policy={})
    job.state = JobState.COMPLETED
    job.started_at = time.time() - 2
    job.finished_at = time.time()
    job.findings = [
        Finding(
            asset="http://127.0.0.1:8000/",
            category="missing_csp",
            title="Missing Content-Security-Policy header",
            severity="low",
            confidence="medium",
            detector="ishastra-http",
            detector_version="1.0.0",
            evidence="response carries no Content-Security-Policy header",
            location="http://127.0.0.1:8000/",
            cwe="CWE-693",
            verification="observed",
        )
    ]
    return job


@pytest.mark.asyncio
async def test_first_persist_of_finished_job_seals_the_chain() -> None:
    result = await record_job(_inline_job(), dict(TENANT))
    result.setdefault("poll_url", f"/api/assess/{result['id']}")
    result.setdefault("cancel_url", f"/api/assess/{result['id']}/cancel")

    assert isinstance(result["audit_chain_hash"], str)
    assert result["audit_chain_hash"]
    assert AssessResponse(**result).audit_chain_hash == result["audit_chain_hash"]
    assert await store.chain_count() >= 1
