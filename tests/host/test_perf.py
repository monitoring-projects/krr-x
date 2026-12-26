from datetime import datetime, timedelta, timezone

import pytest

from robusta_krr.host.metrics import (
    CPU_PRESSURE_METRIC,
    MEMORY_PRESSURE_METRICS,
    PERF_FAULT_METRICS,
    PERF_HARDWARE_METRICS,
    PERF_SCHEDULER_METRICS,
    SCHEDSTAT_WAITING_METRIC,
)
from robusta_krr.host.models import HostIdentity
from robusta_krr.host.perf import analyze_perf_collector_status, analyze_perf_counters, analyze_perf_hardware_trend


def _series(metric_name, values, cpu=None):
    labels = {"source_metric": metric_name}
    if cpu is not None:
        labels["cpu"] = str(cpu)
    return {
        "metric": labels,
        "values": [[index * 300, str(value)] for index, value in enumerate(values)],
    }


def _identity():
    return HostIdentity(name="worker-a", kind="hostname", source_label="nodename")


def _report(scenario, series):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=600)
    return analyze_perf_counters(
        identity=_identity(),
        series=series,
        window_start=start,
        window_end=end,
        step_seconds=300,
        rate_window_seconds=300,
        percentile_value=95,
        minimum_samples=2,
        minimum_coverage=0.5,
        expected_samples=3,
        analysis_scenario=scenario,
    )


def test_scheduler_pressure_requires_same_cpu_time_coincidence():
    report = _report(
        "scheduler-pressure",
        [
            _series(PERF_SCHEDULER_METRICS[0], [10, 0, 10], cpu=0),
            _series(PERF_SCHEDULER_METRICS[1], [1, 0, 1], cpu=0),
            _series(SCHEDSTAT_WAITING_METRIC, [0.2, 0, 0.2], cpu=0),
            _series(CPU_PRESSURE_METRIC, [0.1, 0, 0.2]),
        ],
    )

    assert report.scenario.status == "evidence_coincident"
    assert report.scenario.coincident_sample_count == 2
    assert report.scenario.valid_sample_count == 3
    assert report.metrics[PERF_SCHEDULER_METRICS[1]].cpu_series_count == 1
    assert "not proof" in " ".join(report.scenario.caveats)


def test_scheduler_pressure_does_not_treat_missing_migrations_as_zero():
    report = _report(
        "scheduler-pressure",
        [
            _series(PERF_SCHEDULER_METRICS[0], [10, 10, 10], cpu=0),
            _series(SCHEDSTAT_WAITING_METRIC, [0.2, 0.2, 0.2], cpu=0),
            _series(CPU_PRESSURE_METRIC, [0.1, 0.1, 0.1]),
        ],
    )

    assert report.metrics[PERF_SCHEDULER_METRICS[1]].status == "missing"
    assert report.scenario.status == "metrics_unavailable"


def test_duplicate_cpu_series_are_ambiguous_and_not_summed():
    report = _report(
        "scheduler-pressure",
        [
            _series(PERF_SCHEDULER_METRICS[1], [1, 1, 1], cpu=0),
            _series(PERF_SCHEDULER_METRICS[1], [2, 2, 2], cpu=0),
            _series(SCHEDSTAT_WAITING_METRIC, [0.1, 0.1, 0.1], cpu=0),
            _series(CPU_PRESSURE_METRIC, [0.1, 0.1, 0.1]),
        ],
    )

    assert report.metrics[PERF_SCHEDULER_METRICS[1]].status == "ambiguous"
    assert report.scenario.status == "metrics_unavailable"


def test_page_fault_pressure_requires_perf_vmstat_and_memory_psi_overlap():
    report = _report(
        "page-fault-pressure",
        [
            _series(PERF_FAULT_METRICS[0], [10, 0, 10], cpu=0),
            _series(PERF_FAULT_METRICS[1], [1, 0, 1], cpu=0),
            _series("node_vmstat_pgmajfault", [1, 0, 0]),
            _series(MEMORY_PRESSURE_METRICS[0], [0.1, 0, 0.2]),
            _series(MEMORY_PRESSURE_METRICS[1], [0, 0, 0]),
        ],
    )

    assert report.scenario.status == "evidence_coincident"
    assert report.scenario.coincident_sample_count == 1
    assert report.metrics[PERF_FAULT_METRICS[0]].positive_sample_count == 2


def test_missing_memory_pressure_is_not_reported_as_no_evidence():
    report = _report(
        "page-fault-pressure",
        [
            _series(PERF_FAULT_METRICS[1], [1, 1, 1], cpu=0),
            _series("node_vmstat_pgmajfault", [1, 1, 1]),
        ],
    )

    assert report.scenario.status == "metrics_unavailable"
    assert report.scenario.coincident_sample_count == 0


def test_hardware_trend_compares_same_event_on_common_cpu_labels_only():
    baseline = []
    comparison = []
    for metric_name in PERF_HARDWARE_METRICS:
        baseline.extend(
            [
                _series(metric_name, [100, 100, 100], cpu=0),
                _series(metric_name, [200, 200, 200], cpu=1),
            ]
        )
        comparison.extend(
            [
                _series(metric_name, [150, 150, 150], cpu=0),
                _series(metric_name, [300, 300, 300], cpu=1),
                _series(metric_name, [999, 999, 999], cpu=2),
            ]
        )
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    trend = analyze_perf_hardware_trend(
        identity=_identity(),
        baseline_series=baseline,
        comparison_series=comparison,
        baseline_start=start,
        baseline_end=start + timedelta(seconds=600),
        comparison_start=start + timedelta(days=1),
        comparison_end=start + timedelta(days=1, seconds=600),
        step_seconds=300,
        rate_window_seconds=300,
        percentile_value=95,
        minimum_samples=2,
        minimum_coverage=0.5,
        baseline_expected_samples=3,
        comparison_expected_samples=3,
    )

    instruction = trend.metrics[PERF_HARDWARE_METRICS[0]]
    assert instruction.status == "partial"
    assert instruction.common_cpu_series_count == 2
    assert instruction.baseline_percentile_rate == pytest.approx(200)
    assert instruction.comparison_percentile_rate == pytest.approx(300)
    assert instruction.change_percent == pytest.approx(50)
    assert "time_enabled/time_running" in " ".join(trend.caveats)
    assert "ipc" not in str(trend.dict()).lower()


def test_hardware_trend_rejects_empty_window_sample_counts():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    series = [_series(PERF_HARDWARE_METRICS[0], [1, 1, 1], cpu=0)]
    with pytest.raises(ValueError, match="positive"):
        analyze_perf_hardware_trend(
            identity=_identity(),
            baseline_series=series,
            comparison_series=series,
            baseline_start=start,
            baseline_end=start + timedelta(seconds=600),
            comparison_start=start + timedelta(days=1),
            comparison_end=start + timedelta(days=1, seconds=600),
            step_seconds=300,
            rate_window_seconds=300,
            percentile_value=95,
            minimum_samples=2,
            minimum_coverage=0.5,
            baseline_expected_samples=0,
            comparison_expected_samples=3,
        )


def test_collector_status_distinguishes_health_from_event_family_presence():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    report = analyze_perf_collector_status(
        _identity(),
        [
            {
                "metric": {"source_metric": "node_scrape_collector_success", "collector": "perf"},
                "value": [now.timestamp(), "1"],
            },
            {
                "metric": _series(PERF_SCHEDULER_METRICS[1], [1], cpu=0)["metric"],
                "value": [now.timestamp(), "1"],
            },
        ],
        now,
    )

    assert report.status == "available"
    assert report.success is True
    assert report.families[PERF_SCHEDULER_METRICS[1]].status == "available"
    assert report.families[PERF_HARDWARE_METRICS[0]].status == "missing"
