#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def load_json(filepath: Path) -> dict[str, Any]:
    with open(filepath) as f:
        return json.load(f)


def normalize_results(data: dict[str, Any] | list[dict[str, Any]]) -> dict[str, Any]:
    scenarios = {}
    overall_stats = {"total_requests": 0, "total_failures": 0, "total_response_time": 0.0}

    if isinstance(data, list):
        stats_list = data
    elif isinstance(data, dict) and "stats" in data:
        stats_list = data["stats"]
    else:
        return {"overall": {}, "scenarios": {}}

    for entry in stats_list:
        name = entry.get("name", "")
        method = entry.get("method", "")
        scenario_name = f"{method} {name}" if method and method not in name else name

        num_requests = entry.get("num_requests", 0)
        num_failures = entry.get("num_failures", 0)

        if "avg_response_time" in entry:
            avg_rt = entry["avg_response_time"]
        elif "total_response_time" in entry and num_requests > 0:
            avg_rt = entry["total_response_time"] / num_requests
        else:
            avg_rt = 0.0

        response_times = entry.get("response_times", {})
        p95 = entry.get("response_time_percentile_95")
        p99 = entry.get("response_time_percentile_99")

        if p95 is None or p99 is None:
            numeric_keys = [int(k) for k in response_times if k.isdigit()]
            if numeric_keys:
                max_threshold = max(numeric_keys)
                if p95 is None:
                    p95 = max_threshold
                if p99 is None:
                    p99 = max_threshold

        if p95 is None:
            p95 = avg_rt
        if p99 is None:
            p99 = avg_rt

        scenarios[scenario_name] = {
            "avg_duration": avg_rt,
            "p95_duration": p95,
            "p99_duration": p99,
            "error_rate": num_failures / num_requests if num_requests > 0 else 0,
        }

        overall_stats["total_requests"] += num_requests
        overall_stats["total_failures"] += num_failures
        overall_stats["total_response_time"] += avg_rt * num_requests

    total_reqs = overall_stats["total_requests"]
    if total_reqs > 0:
        overall = {
            "avg_duration": overall_stats["total_response_time"] / total_reqs,
            "p95_duration": max((s["p95_duration"] for s in scenarios.values()), default=0),
            "p99_duration": max((s["p99_duration"] for s in scenarios.values()), default=0),
            "error_rate": overall_stats["total_failures"] / total_reqs,
        }
    else:
        overall = {"avg_duration": 0, "p95_duration": 0, "p99_duration": 0, "error_rate": 0}

    return {"overall": overall, "scenarios": scenarios}


def compare_metrics(
    current: dict[str, Any],
    baseline: dict[str, Any],
    threshold: float = 0.15,
) -> tuple[bool, list[str]]:
    failures = []

    current_overall = current.get("overall", {})
    baseline_overall = baseline.get("overall", {})

    metrics_to_check = [
        ("avg_duration", "Average Duration"),
        ("p95_duration", "P95 Duration"),
        ("p99_duration", "P99 Duration"),
        ("error_rate", "Error Rate"),
    ]

    for metric_key, metric_name in metrics_to_check:
        current_val = current_overall.get(metric_key, 0)
        baseline_val = baseline_overall.get(metric_key, 0)

        if baseline_val > 0:
            regression = (current_val - baseline_val) / baseline_val
            if regression > threshold:
                failures.append(
                    f"{metric_name}: {current_val:.2f} vs baseline {baseline_val:.2f} "
                    f"({regression * 100:.1f}% regression, threshold: {threshold * 100:.1f}%)"
                )

    current_scenarios = current.get("scenarios", {})
    baseline_scenarios = baseline.get("scenarios", {})

    for scenario_name in current_scenarios:
        if scenario_name not in baseline_scenarios:
            continue

        current_scenario = current_scenarios[scenario_name]
        baseline_scenario = baseline_scenarios[scenario_name]

        if "error" in current_scenario or "error" in baseline_scenario:
            continue

        for metric_key, metric_name in metrics_to_check:
            current_val = current_scenario.get(metric_key, 0)
            baseline_val = baseline_scenario.get(metric_key, 0)

            if baseline_val > 0:
                regression = (current_val - baseline_val) / baseline_val
                if regression > threshold:
                    failures.append(
                        f"[{scenario_name}] {metric_name}: {current_val:.2f} vs baseline {baseline_val:.2f} "
                        f"({regression * 100:.1f}% regression, threshold: {threshold * 100:.1f}%)"
                    )

    for scenario_name in current_scenarios:
        if scenario_name not in baseline_scenarios:
            continue

        current_scenario = current_scenarios[scenario_name]
        baseline_scenario = baseline_scenarios[scenario_name]

        if "error" in current_scenario or "error" in baseline_scenario:
            continue

        current_success = 1.0 - current_scenario.get("error_rate", 0)
        baseline_success = 1.0 - baseline_scenario.get("error_rate", 0)

        if baseline_success > 0:
            regression = (baseline_success - current_success) / baseline_success
            if regression > threshold:
                failures.append(
                    f"[{scenario_name}] Success Rate: {current_success * 100:.1f}% "
                    f"vs baseline {baseline_success * 100:.1f}% "
                    f"({regression * 100:.1f}% regression, threshold: {threshold * 100:.1f}%)"
                )

    return len(failures) == 0, failures


def compare_k6_results(
    current_file: Path,
    baseline_file: Path,
    threshold: float = 0.15,
) -> int:

    if not current_file.exists():
        print(f"ERROR: Current results file not found: {current_file}")
        return 2

    if not baseline_file.exists():
        print(f"ERROR: Baseline file not found: {baseline_file}")
        print("Run with --create-baseline to create initial baseline")
        return 2

    current_raw = load_json(current_file)
    baseline_raw = load_json(baseline_file)

    current = normalize_results(current_raw)
    baseline = normalize_results(baseline_raw)

    if not current.get("scenarios") or not baseline.get("scenarios"):
        print(f"Comparing {current_file} against baseline {baseline_file}")
        print(f"Regression threshold: {threshold * 100:.1f}%")
        print()
        print("❌ UNRECOGNIZED FORMAT: No comparable scenarios found")
        return 2

    print(f"Comparing {current_file} against baseline {baseline_file}")
    print(f"Regression threshold: {threshold * 100:.1f}%")
    print()

    passed, failures = compare_metrics(current, baseline, threshold)

    if failures:
        print("❌ REGRESSION DETECTED:")
        for failure in failures:
            print(f"  - {failure}")
        print()
        return 1

    print("✅ NO REGRESSION: All metrics within threshold")
    return 0


def create_baseline(current_file: Path, baseline_file: Path) -> int:
    if not current_file.exists():
        print(f"ERROR: Current results file not found: {current_file}")
        return 2

    current_raw = load_json(current_file)
    current = normalize_results(current_raw)

    if not current.get("scenarios"):
        print(f"ERROR: Unrecognized format in {current_file}")
        return 2

    baseline_file.parent.mkdir(parents=True, exist_ok=True)
    baseline_file.write_text(json.dumps(current, indent=2))
    print(f"✅ Baseline created at {baseline_file}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark regression detection for CI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Compare current results against baseline
  python scripts/benchmark_regression.py \\
    --current benchmark-results.json --baseline baseline.json

  # Create initial baseline
  python scripts/benchmark_regression.py \\
    --current benchmark-results.json --baseline baseline.json --create-baseline

  # Custom threshold (20% regression allowed)
  python scripts/benchmark_regression.py \\
    --current benchmark-results.json --baseline baseline.json --threshold 0.20
        """,
    )

    parser.add_argument(
        "--current",
        type=Path,
        required=True,
        help="Current benchmark results JSON file",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        required=True,
        help="Baseline benchmark results JSON file",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.15,
        help="Regression threshold as fraction (default: 0.15 = 15%%)",
    )
    parser.add_argument(
        "--create-baseline",
        action="store_true",
        help="Create baseline from current results instead of comparing",
    )

    args = parser.parse_args()

    if args.create_baseline:
        return create_baseline(args.current, args.baseline)

    return compare_k6_results(args.current, args.baseline, args.threshold)


if __name__ == "__main__":
    sys.exit(main())
