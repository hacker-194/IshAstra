"""Pacing used by the 1-hour assessment soak."""

from __future__ import annotations

import pytest
from scripts.assessment_load_check import Pacer


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_emits_one_slot_every_interval():
    clock = Clock()
    pacer = Pacer(4, 0, clock=clock)

    assert pacer.wait() == 0.0
    clock.now = 0.25
    assert pacer.wait() == 0.0
    clock.now = 0.30
    assert pacer.wait() == pytest.approx(0.20)


def test_expires_after_duration():
    clock = Clock()
    pacer = Pacer(1, 2, clock=clock)

    assert pacer.wait() == 0.0
    clock.now = 2.0
    assert pacer.wait() is None
    assert pacer.expired


def test_rate_zero_means_no_wait():
    pacer = Pacer(0, 0)
    assert pacer.wait() == 0.0
