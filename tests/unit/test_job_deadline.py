"""The job timeout is one overall budget, shared by every adapter."""

from __future__ import annotations

import time
from unittest.mock import patch

from ishastra.core.adapters import AdapterResult
from ishastra.core.jobs import JobState, execute, prepare
from ishastra.core.scope import Scope


def _scope() -> Scope:
    return Scope(
        program="deadline-test",
        authorized_by="tester",
        authorization_ref="ref",
        include=("127.0.0.1",),
        authorized_networks=("127.0.0.0/8",),
        allowed_ports=(80,),
    )


class _Adapter:
    def __init__(self, adapter_id: str, seen: list[tuple[str, float]], sleep: float = 0.0) -> None:
        self.id = adapter_id
        self.requires = ()
        self._seen = seen
        self._sleep = sleep

    def available(self) -> tuple[bool, str]:
        return True, "ok"

    def assess(self, target, timeout, cancel, context):
        self._seen.append((self.id, timeout))
        time.sleep(self._sleep)
        return AdapterResult()


@patch("ishastra.core.jobs.adapter_module.select")
def test_adapters_share_one_deadline(mock_select) -> None:
    seen: list[tuple[str, float]] = []
    mock_select.return_value = [_Adapter("first", seen), _Adapter("second", seen, sleep=0.1)]

    job = prepare("http://127.0.0.1/", scope_snapshot=_scope(), timeout=1.0)
    started = time.monotonic()
    execute(job)
    elapsed = time.monotonic() - started

    assert [name for name, _ in seen] == ["first", "second"]
    # Setup consumes part of the budget, so the first adapter never sees the
    # full timeout; the point is that the second sees less than the first.
    assert 0 < seen[1][1] < seen[0][1] < 1.0
    assert elapsed < 1.0 + 0.3
    assert job.state is JobState.COMPLETED


@patch("ishastra.core.jobs.adapter_module.select")
def test_exhausted_deadline_skips_remaining_adapters(mock_select) -> None:
    seen: list[tuple[str, float]] = []
    mock_select.return_value = [
        _Adapter("slow", seen, sleep=0.2),
        _Adapter("never-runs", seen),
    ]

    job = prepare("http://127.0.0.1/", scope_snapshot=_scope(), timeout=0.05)
    execute(job)

    assert [name for name, _ in seen] == ["slow"]
    assert job.state is JobState.PARTIAL
    assert job.runs[-1].adapter == "never-runs"
    assert job.runs[-1].state.value == "timeout"
