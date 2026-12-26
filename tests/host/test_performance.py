from datetime import datetime, timedelta, timezone

from robusta_krr.host.models import HostIdentity, ResourceAssessment
from robusta_krr.host.performance import analyze_performance_signals


def sample_series(metric, values, timestamps, extra_labels=None):
    labels = dict(extra_labels or {})
    if metric:
        labels["source_metric"] = metric
    return {
        "metric": labels,
        "values": [[timestamp, str(value)] for timestamp, value in zip(timestamps, values)],
    }


def context(resource):
    return ResourceAssessment(
        resource=resource,
        status="observation_only",
        current_capacity=4 if resource == "cpu" else 8 * 1024**3,
        capacity_unit="logical_cores" if resource == "cpu" else "bytes",
        observation_unit="busy_core_equivalents" if resource == "cpu" else "nonavailable_bytes",
        percentile=95,
        sample_count=3,
        expected_sample_count=3,
        coverage=1.0,
    )


def analyze(
    timestamps,
    scheduler_values=None,
    cpu_pressure_values=None,
    memory_pressure_values=None,
    vmstat_values=None,
    topology_values=None,
    cpu_counts=None,
    max_series=None,
    extra_cpu_pressure_series=None,
    analysis_scenario="all",
):
    start = datetime.fromtimestamp(timestamps[0], timezone.utc)
    end = start + timedelta(seconds=300 * (len(timestamps) - 1))
    scheduler = [] if scheduler_values is None else [sample_series("", scheduler_values, timestamps)]
    completeness = []
    if cpu_counts is not None:
        completeness.append(sample_series("", cpu_counts, timestamps, {"check": "cpu_count"}))
    if max_series is not None:
        completeness.append(sample_series("", max_series, timestamps, {"check": "max_per_cpu_series"}))
    pressure = []
    if cpu_pressure_values is not None:
        pressure.append(sample_series("node_pressure_cpu_waiting_seconds_total", cpu_pressure_values, timestamps))
    if extra_cpu_pressure_series:
        pressure.extend(extra_cpu_pressure_series)
    if memory_pressure_values is not None:
        pressure.append(sample_series("node_pressure_memory_waiting_seconds_total", memory_pressure_values, timestamps))
    vmstat = []
    if vmstat_values is not None:
        vmstat.append(sample_series("node_vmstat_pgmajfault", vmstat_values, timestamps))

    return analyze_performance_signals(
        identity=HostIdentity(name="worker-a", kind="hostname", source_label="nodename"),
        cpu_context=None if analysis_scenario == "memory_pressure_reclaim" else context("cpu"),
        memory_context=None if analysis_scenario == "cpu_scheduling_delay" else context("memory"),
        window_start=start,
        window_end=end,
        step_seconds=300,
        rate_window_seconds=300,
        percentile_value=95,
        minimum_samples=2,
        minimum_coverage=1.0,
        expected_samples=len(timestamps),
        cpu_topology_series=[sample_series("", topology_values or [4] * len(timestamps), timestamps)],
        scheduler_wait_series=scheduler,
        scheduler_completeness_series=completeness,
        pressure_series=pressure,
        vmstat_series=vmstat,
        analysis_scenario=analysis_scenario,
    )


def test_scenarios_require_positive_signals_at_the_same_accepted_timestamps():
    timestamps = [1735689600.0, 1735689900.0, 1735690200.0]
    report = analyze(
        timestamps,
        scheduler_values=[0.0, 0.2, 0.4],
        cpu_pressure_values=[0.0, 0.1, 0.1],
        memory_pressure_values=[0.0, 0.1, 0.0],
        vmstat_values=[0.0, 2.0, 0.0],
        topology_values=[4, 4, 4],
        cpu_counts=[4, 4, 4],
        max_series=[1, 1, 1],
    )

    assert report.scenarios[0].status == "host_signals_coincident"
    assert report.scenarios[0].coincident_interval_count == 2
    assert report.scenarios[1].status == "host_signals_coincident"
    assert report.scenarios[1].coincident_interval_count == 1
    assert "node_vmstat_pgmajfault" in report.scenarios[1].supporting_signals


def test_positive_signals_in_different_intervals_are_not_coincident():
    timestamps = [1735689600.0, 1735689900.0]
    report = analyze(
        timestamps,
        scheduler_values=[1.0, 0.0],
        cpu_pressure_values=[0.0, 0.1],
        topology_values=[4, 4],
        cpu_counts=[4, 4],
        max_series=[1, 1],
    )

    assert report.scenarios[0].status == "single_signal_observed"
    assert report.scenarios[0].positive_interval_count == 2
    assert report.scenarios[0].coincident_interval_count == 0
    assert report.scenarios[1].status == "metrics_unavailable"


def test_missing_and_duplicate_series_are_not_converted_to_zero():
    timestamps = [1735689600.0, 1735689900.0]
    missing = analyze(timestamps)
    assert missing.signals["node_pressure_cpu_waiting_seconds_total"].status == "missing"
    assert missing.signals["node_pressure_memory_stalled_seconds_total"].status == "missing"
    assert missing.scenarios[0].status == "metrics_unavailable"
    assert missing.scenarios[1].status == "metrics_unavailable"

    duplicate_pressure = [
        sample_series("node_pressure_cpu_waiting_seconds_total", [0.1, 0.2], timestamps),
        sample_series("node_pressure_cpu_waiting_seconds_total", [0.0, 0.0], timestamps),
    ]
    duplicate = analyze(
        timestamps,
        scheduler_values=[0.1, 0.2],
        topology_values=[4, 4],
        cpu_counts=[4, 4],
        max_series=[1, 1],
        extra_cpu_pressure_series=duplicate_pressure,
    )
    assert duplicate.signals["node_pressure_cpu_waiting_seconds_total"].status == "ambiguous"
    assert duplicate.scenarios[0].status == "single_signal_observed"


def test_scheduler_topology_mismatch_reduces_coverage():
    timestamps = [1735689600.0, 1735689900.0]
    report = analyze(
        timestamps,
        scheduler_values=[0.2, 0.3],
        topology_values=[4, 4],
        cpu_counts=[4, 3],
        max_series=[1, 1],
    )

    scheduler = report.signals["node_schedstat_waiting_seconds_total"]
    assert scheduler.status == "insufficient_data"
    assert scheduler.sample_count == 1
    assert scheduler.coverage == 0.5
    assert report.scenarios[0].status == "insufficient_data"


def test_valid_zero_series_can_report_no_signal_without_filling_missing_metrics():
    timestamps = [1735689600.0, 1735689900.0]
    report = analyze(
        timestamps,
        scheduler_values=[0.0, 0.0],
        cpu_pressure_values=[0.0, 0.0],
        memory_pressure_values=[0.0, 0.0],
        vmstat_values=[0.0, 0.0],
        topology_values=[4, 4],
        cpu_counts=[4, 4],
        max_series=[1, 1],
    )

    assert report.scenarios[0].status == "no_host_signal_observed"
    assert report.scenarios[1].status == "no_host_signal_observed"
    assert report.signals["node_vmstat_pswpin"].status == "missing"


def test_invalid_negative_samples_are_discarded_and_lower_coverage():
    timestamps = [1735689600.0, 1735689900.0]
    report = analyze(
        timestamps,
        scheduler_values=[0.2, -1.0],
        cpu_pressure_values=[0.1, 0.1],
        topology_values=[4, 4],
        cpu_counts=[4, 4],
        max_series=[1, 1],
    )

    scheduler = report.signals["node_schedstat_waiting_seconds_total"]
    assert scheduler.status == "insufficient_data"
    assert scheduler.invalid_sample_count == 1
    assert scheduler.sample_count == 1


def test_cpu_scheduling_scope_contains_only_cpu_context_and_signals():
    timestamps = [1735689600.0, 1735689900.0]
    report = analyze(
        timestamps,
        scheduler_values=[0.2, 0.3],
        cpu_pressure_values=[0.1, 0.1],
        memory_pressure_values=[0.1, 0.0],
        vmstat_values=[0.0, 1.0],
        topology_values=[4, 4],
        cpu_counts=[4, 4],
        max_series=[1, 1],
        analysis_scenario="cpu_scheduling_delay",
    )

    assert report.analysis_scenario == "cpu_scheduling_delay"
    assert report.cpu_context is not None
    assert report.memory_context is None
    assert set(report.signals) == {
        "node_schedstat_waiting_seconds_total",
        "node_pressure_cpu_waiting_seconds_total",
    }
    assert [scenario.name for scenario in report.scenarios] == ["cpu_scheduling_delay"]


def test_memory_pressure_scope_contains_only_memory_context_and_signals():
    timestamps = [1735689600.0, 1735689900.0]
    report = analyze(
        timestamps,
        scheduler_values=[0.2, 0.3],
        cpu_pressure_values=[0.1, 0.1],
        memory_pressure_values=[0.1, 0.0],
        vmstat_values=[0.0, 1.0],
        topology_values=[4, 4],
        cpu_counts=[4, 4],
        max_series=[1, 1],
        analysis_scenario="memory_pressure_reclaim",
    )

    assert report.analysis_scenario == "memory_pressure_reclaim"
    assert report.cpu_context is None
    assert report.memory_context is not None
    assert "node_schedstat_waiting_seconds_total" not in report.signals
    assert "node_pressure_cpu_waiting_seconds_total" not in report.signals
    assert "node_pressure_memory_waiting_seconds_total" in report.signals
    assert "node_vmstat_pgmajfault" in report.signals
    assert [scenario.name for scenario in report.scenarios] == ["memory_pressure_reclaim"]
