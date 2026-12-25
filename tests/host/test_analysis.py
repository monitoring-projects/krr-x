import pytest

from robusta_krr.host.analysis import analyze_cpu, analyze_memory

TIMESTAMPS = [100, 200, 300, 400]
MEMORY_TOTAL = float(8 * 1024**3)


def rate_series(mode, values, timestamps=TIMESTAMPS):
    return {
        "metric": {"mode": mode},
        "values": [[timestamp, str(value)] for timestamp, value in zip(timestamps, values)],
    }


def memory_series(metric_name, values, timestamps=TIMESTAMPS):
    return {
        "metric": {"__name__": metric_name},
        "values": [[timestamp, str(value)] for timestamp, value in zip(timestamps, values)],
    }


def topology_series(values, timestamps=TIMESTAMPS):
    return [{"values": [[timestamp, str(value)] for timestamp, value in zip(timestamps, values)]}]


def mode_completeness_series(
    cpu_counts,
    max_series_counts=None,
    timestamps=TIMESTAMPS,
    cpu_counts_by_mode=None,
    max_series_counts_by_mode=None,
):
    max_series_counts = max_series_counts or [1] * len(cpu_counts)
    return [
        {
            "metric": {"mode": mode, "check": check},
            "values": [[timestamp, str(value)] for timestamp, value in zip(timestamps, values)],
        }
        for mode in ("idle", "iowait", "steal")
        for check, values in (
            ("cpu_count", (cpu_counts_by_mode or {}).get(mode, cpu_counts)),
            ("max_per_cpu_series", (max_series_counts_by_mode or {}).get(mode, max_series_counts)),
        )
    ]


def test_cpu_capacity_uses_busy_cores_and_reports_wait_and_steal_separately():
    series = [
        rate_series("idle", [0.5] * 4),
        rate_series("iowait", [0.25] * 4),
        rate_series("steal", [0.25] * 4),
    ]

    result = analyze_cpu(
        series,
        topology_series=topology_series([4] * 4),
        expected_samples=4,
        target_utilization=0.5,
        minimum_samples=4,
        mode_completeness_series=mode_completeness_series([4] * 4),
    )

    assert result.status == "needs_capacity"
    assert result.observed_percentile == pytest.approx(3.0)
    assert result.required_capacity == 6
    assert result.recommended_capacity == 6
    assert result.additional_capacity == 2
    assert result.supporting_observations["iowait_core_equivalents_p95"] == pytest.approx(0.25)
    assert result.supporting_observations["steal_core_equivalents_p95"] == pytest.approx(0.25)


def test_cpu_reports_a_downsize_candidate_when_current_capacity_exceeds_requirement():
    series = [
        rate_series("idle", [2.0] * 4),
        rate_series("iowait", [0.5] * 4),
        rate_series("steal", [0.5] * 4),
    ]

    result = analyze_cpu(
        series,
        topology_series=topology_series([4] * 4),
        expected_samples=4,
        target_utilization=0.5,
        minimum_samples=4,
        mode_completeness_series=mode_completeness_series([4] * 4),
    )

    assert result.status == "can_downsize"
    assert result.required_capacity == 2
    assert result.current_capacity == 4
    assert result.recommended_capacity == 2
    assert result.additional_capacity == 0
    assert result.reducible_capacity == 2


def test_cpu_candidate_equal_to_current_capacity_meets_target():
    series = [
        rate_series("idle", [2.0] * 4),
        rate_series("iowait", [0.5] * 4),
        rate_series("steal", [0.5] * 4),
    ]

    result = analyze_cpu(
        series,
        topology_series([4] * 4),
        expected_samples=4,
        target_utilization=0.25,
        minimum_samples=4,
        mode_completeness_series=mode_completeness_series([4] * 4),
    )

    assert result.status == "meets_target"
    assert result.required_capacity == 4
    assert result.recommended_capacity == 4
    assert result.additional_capacity == 0
    assert result.reducible_capacity == 0


def test_cpu_without_target_is_observation_only():
    series = [
        rate_series("idle", [2.0] * 4),
        rate_series("iowait", [0.5] * 4),
        rate_series("steal", [0.5] * 4),
    ]

    result = analyze_cpu(
        series,
        topology_series([4] * 4),
        4,
        None,
        minimum_samples=4,
        mode_completeness_series=mode_completeness_series([4] * 4),
    )

    assert result.status == "observation_only"
    assert result.observed_percentile == pytest.approx(1.0)
    assert result.required_capacity is None


def test_cpu_missing_mode_or_low_coverage_blocks_candidate():
    missing_mode = analyze_cpu(
        [rate_series("idle", [1.0] * 4), rate_series("iowait", [0.0] * 4)],
        topology_series([4] * 4),
        4,
        0.7,
        minimum_samples=1,
        mode_completeness_series=mode_completeness_series([4] * 4),
    )
    gaps = [
        rate_series("idle", [1.0, 1.0], [100, 300]),
        rate_series("iowait", [0.0, 0.0], [100, 300]),
        rate_series("steal", [0.0, 0.0], [100, 300]),
    ]
    low_coverage = analyze_cpu(
        gaps,
        topology_series([4, 4], [100, 300]),
        4,
        0.7,
        minimum_samples=1,
        minimum_coverage=0.75,
        mode_completeness_series=mode_completeness_series([4, 4], timestamps=[100, 300]),
    )

    assert missing_mode.status == "insufficient_data"
    assert missing_mode.required_capacity is None
    assert low_coverage.status == "insufficient_data"
    assert low_coverage.required_capacity is None


def test_cpu_partial_per_cpu_mode_coverage_blocks_capacity_candidate():
    series = [
        rate_series("idle", [0.5] * 4),
        rate_series("iowait", [0.25] * 4),
        rate_series("steal", [0.25] * 4),
    ]
    missing_core = mode_completeness_series(
        [4] * 4,
        cpu_counts_by_mode={"iowait": [4, 4, 3, 4]},
    )

    result = analyze_cpu(
        series,
        topology_series([4] * 4),
        expected_samples=4,
        target_utilization=0.5,
        minimum_samples=1,
        minimum_coverage=0.8,
        mode_completeness_series=missing_core,
    )

    assert result.status == "insufficient_data"
    assert result.required_capacity is None
    assert result.sample_count == 3

    duplicate_series = mode_completeness_series(
        [4] * 4,
        max_series_counts_by_mode={"steal": [1, 2, 1, 1]},
    )
    duplicate = analyze_cpu(
        series,
        topology_series([4] * 4),
        expected_samples=4,
        target_utilization=0.5,
        minimum_samples=1,
        mode_completeness_series=duplicate_series,
    )

    assert duplicate.status == "insufficient_data"
    assert duplicate.required_capacity is None
    assert duplicate.sample_count == 3


def test_cpu_topology_change_blocks_capacity_candidate():
    series = [
        rate_series("idle", [0.5] * 4),
        rate_series("iowait", [0.25] * 4),
        rate_series("steal", [0.25] * 4),
    ]

    result = analyze_cpu(
        series,
        topology_series([4, 4, 8, 8]),
        expected_samples=4,
        target_utilization=0.5,
        minimum_samples=4,
        mode_completeness_series=mode_completeness_series([4, 4, 8, 8]),
    )

    assert result.status == "insufficient_data"
    assert result.required_capacity is None
    assert any("topology changed" in caveat for caveat in result.caveats)


def test_memory_candidate_uses_available_headroom_proxy_and_explicit_target():
    total = memory_series("node_memory_MemTotal_bytes", [MEMORY_TOTAL] * 4)
    available = memory_series("node_memory_MemAvailable_bytes", [2 * 1024**3] * 4)

    result = analyze_memory([total], [available], 4, 0.5, minimum_samples=4)

    assert result.status == "needs_capacity"
    assert result.observed_percentile == 6 * 1024**3
    assert result.current_capacity == MEMORY_TOTAL
    assert result.required_capacity == 12 * 1024**3
    assert result.additional_capacity == 4 * 1024**3
    assert result.reducible_capacity == 0
    assert result.supporting_observations["available_bytes_p05"] == 2 * 1024**3
    assert any("not process RSS" in caveat for caveat in result.caveats)


def test_memory_reports_a_downsize_candidate_when_occupancy_is_below_target():
    total = memory_series("node_memory_MemTotal_bytes", [MEMORY_TOTAL] * 4)
    available = memory_series("node_memory_MemAvailable_bytes", [5 * 1024**3] * 4)

    result = analyze_memory([total], [available], 4, 0.5, minimum_samples=4)

    assert result.status == "can_downsize"
    assert result.current_capacity == MEMORY_TOTAL
    assert result.observed_percentile == 3 * 1024**3
    assert result.required_capacity == 6 * 1024**3
    assert result.recommended_capacity == 6 * 1024**3
    assert result.additional_capacity == 0
    assert result.reducible_capacity == 2 * 1024**3


def test_memory_zero_occupancy_does_not_produce_a_zero_capacity_candidate():
    total = memory_series("node_memory_MemTotal_bytes", [MEMORY_TOTAL] * 4)
    available = memory_series("node_memory_MemAvailable_bytes", [MEMORY_TOTAL] * 4)

    result = analyze_memory([total], [available], 4, 0.8, minimum_samples=4)

    assert result.status == "observation_only"
    assert result.observed_percentile == 0
    assert result.required_capacity is None
    assert result.recommended_capacity is None
    assert result.reducible_capacity is None
    assert any("occupancy percentile is zero" in caveat for caveat in result.caveats)


def test_memory_without_target_reports_observation_without_capacity_candidate():
    total = memory_series("node_memory_MemTotal_bytes", [MEMORY_TOTAL] * 4)
    available = memory_series("node_memory_MemAvailable_bytes", [2 * 1024**3] * 4)

    result = analyze_memory([total], [available], 4, None, minimum_samples=4)

    assert result.status == "observation_only"
    assert result.required_capacity is None
    assert result.observed_percentile == 6 * 1024**3


def test_memory_target_change_or_missing_metric_blocks_candidate():
    changing_total = memory_series(
        "node_memory_MemTotal_bytes",
        [MEMORY_TOTAL, MEMORY_TOTAL, MEMORY_TOTAL + 1024**3, MEMORY_TOTAL + 1024**3],
    )
    available = memory_series("node_memory_MemAvailable_bytes", [2 * 1024**3] * 4)

    changed = analyze_memory([changing_total], [available], 4, 0.8, minimum_samples=1)
    missing = analyze_memory([], [available], 4, 0.8, minimum_samples=1)

    assert changed.status == "insufficient_data"
    assert changed.required_capacity is None
    assert missing.status == "insufficient_data"
    assert missing.required_capacity is None


def test_capacity_target_must_be_between_zero_and_one():
    with pytest.raises(ValueError, match="target utilization"):
        analyze_cpu([], [], 4, 1.1)

    with pytest.raises(ValueError, match="target utilization"):
        analyze_memory([], [], 4, 0)
