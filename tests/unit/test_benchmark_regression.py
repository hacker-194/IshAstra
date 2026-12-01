"""The soak job feeds Locust JSON to the regression gate.

Before normalization the gate found no metrics and passed unconditionally.
"""

from __future__ import annotations

import json

from scripts.benchmark_regression import compare_k6_results, normalize_results

LOCUST = {
    "stats": [
        {
            "name": "GET /api/health",
            "num_requests": 90,
            "num_failures": 0,
            "avg_response_time": 10.0,
            "response_time_percentile_95": 20.0,
            "response_time_percentile_99": 30.0,
        },
        {
            "name": "GET /api/assess",
            "num_requests": 10,
            "num_failures": 1,
            "avg_response_time": 110.0,
            "response_time_percentile_95": 200.0,
            "response_time_percentile_99": 300.0,
        },
    ]
}


def test_locust_stats_become_comparable_metrics() -> None:
    normalized = normalize_results(LOCUST)

    assert set(normalized["scenarios"]) == {"GET /api/health", "GET /api/assess"}
    assert normalized["overall"]["avg_duration"] == 20.0  # (90*10 + 10*110) / 100
    assert normalized["overall"]["p95_duration"] == 200.0
    assert normalized["overall"]["error_rate"] == 0.01


def test_regression_is_detected_against_locust_baseline(tmp_path) -> None:
    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    baseline.write_text(json.dumps(LOCUST))

    slower = {"stats": [dict(entry) for entry in LOCUST["stats"]]}
    for entry in slower["stats"]:
        entry["avg_response_time"] *= 2
    current.write_text(json.dumps(slower))

    assert compare_k6_results(current, baseline, threshold=0.15) == 1


LOCUST_247 = [
    {
        "name": "/api/health",
        "method": "GET",
        "num_requests": 100,
        "num_failures": 0,
        "total_response_time": 1000.0,
        "response_times": {"2": 90, "200": 10},
    },
    {
        "name": "/api/assess",
        "method": "GET",
        "num_requests": 100,
        "num_failures": 5,
        "total_response_time": 5000.0,
        "response_times": {"10": 50, "500": 50},
    },
]


def test_locust_247_list_layout_is_normalized() -> None:
    normalized = normalize_results(LOCUST_247)

    assert set(normalized["scenarios"]) == {"GET /api/health", "GET /api/assess"}
    assert normalized["overall"]["avg_duration"] == 30.0
    assert normalized["overall"]["p95_duration"] == 500.0
    assert normalized["overall"]["error_rate"] == 0.025


def test_unrecognized_format_fails_closed(tmp_path) -> None:
    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    baseline.write_text(json.dumps({"unexpected": True}))
    current.write_text(json.dumps({"unexpected": True}))

    assert compare_k6_results(current, baseline) == 2
