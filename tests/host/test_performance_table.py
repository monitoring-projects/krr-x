from datetime import datetime, timedelta, timezone
from io import StringIO

from rich.console import Console

from robusta_krr.host.models import (
    HostIdentity,
    HostPerformanceBatch,
    HostPerformanceReport,
    HostPerformanceResult,
    HostPerformanceScenario,
    HostSignalSummary,
    ResourceAssessment,
)
from robusta_krr.host.table import host_performance_tables

GIB = 1024**3


def test_performance_table_presents_context_coincidence_and_data_gaps():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(days=5)
    identity = HostIdentity(name="worker-a", kind="hostname", source_label="nodename")
    cpu_context = ResourceAssessment(
        resource="cpu",
        status="observation_only",
        current_capacity=16,
        capacity_unit="logical_cores",
        observed_percentile=5,
        observation_unit="busy_core_equivalents",
        percentile=95,
        sample_count=9,
        expected_sample_count=10,
        coverage=0.9,
    )
    memory_context = ResourceAssessment(
        resource="memory",
        status="observation_only",
        current_capacity=100 * GIB,
        capacity_unit="bytes",
        observed_percentile=80 * GIB,
        observation_unit="nonavailable_bytes",
        percentile=95,
        sample_count=9,
        expected_sample_count=10,
        coverage=0.9,
        supporting_observations={
            "available_bytes_p05": 20 * GIB,
            "available_ratio_p05": 0.2,
        },
    )
    signals = {
        "node_pressure_cpu_waiting_seconds_total": HostSignalSummary(
            metric_name="node_pressure_cpu_waiting_seconds_total",
            unit="seconds_per_second",
            status="available",
            sample_count=9,
            expected_sample_count=10,
            coverage=0.9,
            percentile_rate=0.0007,
            positive_interval_count=9,
        ),
        "node_schedstat_waiting_seconds_total": HostSignalSummary(
            metric_name="node_schedstat_waiting_seconds_total",
            unit="cpu_seconds_per_second",
            status="available",
            sample_count=9,
            expected_sample_count=10,
            coverage=0.9,
            percentile_rate=0.1,
            positive_interval_count=9,
        ),
        "node_pressure_memory_waiting_seconds_total": HostSignalSummary(
            metric_name="node_pressure_memory_waiting_seconds_total",
            unit="seconds_per_second",
            status="available",
            sample_count=9,
            expected_sample_count=10,
            coverage=0.9,
            percentile_rate=0.0002,
            positive_interval_count=5,
        ),
        "node_pressure_memory_stalled_seconds_total": HostSignalSummary(
            metric_name="node_pressure_memory_stalled_seconds_total",
            unit="seconds_per_second",
            status="available",
            sample_count=9,
            expected_sample_count=10,
            coverage=0.9,
            percentile_rate=0.00001,
            positive_interval_count=4,
        ),
        "node_vmstat_pgmajfault": HostSignalSummary(
            metric_name="node_vmstat_pgmajfault",
            unit="faults_per_second",
            status="available",
            sample_count=9,
            expected_sample_count=10,
            coverage=0.9,
            percentile_rate=0.6,
            positive_interval_count=7,
        ),
        "node_vmstat_pswpin": HostSignalSummary(
            metric_name="node_vmstat_pswpin",
            unit="pages_per_second",
            status="available",
            sample_count=9,
            expected_sample_count=10,
            coverage=0.9,
            percentile_rate=0,
            positive_interval_count=0,
        ),
        "node_vmstat_pswpout": HostSignalSummary(
            metric_name="node_vmstat_pswpout",
            unit="pages_per_second",
            status="available",
            sample_count=9,
            expected_sample_count=10,
            coverage=0.9,
            percentile_rate=0,
            positive_interval_count=0,
        ),
        "node_vmstat_oom_kill": HostSignalSummary(
            metric_name="node_vmstat_oom_kill",
            unit="events_per_second",
            status="available",
            sample_count=9,
            expected_sample_count=10,
            coverage=0.9,
            percentile_rate=0.003,
            positive_interval_count=2,
        ),
        "node_vmstat_pgscan_direct": HostSignalSummary(
            metric_name="node_vmstat_pgscan_direct",
            unit="pages_per_second",
            status="missing",
            sample_count=0,
            expected_sample_count=10,
            coverage=0,
        ),
    }
    report = HostPerformanceReport(
        identity=identity,
        window_start=start,
        window_end=end,
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=5,
        minimum_coverage=0.8,
        cpu_context=cpu_context,
        memory_context=memory_context,
        signals=signals,
        scenarios=[
            HostPerformanceScenario(
                name="cpu_scheduling_delay",
                status="host_signals_coincident",
                valid_interval_count=9,
                expected_sample_count=10,
                coverage=0.9,
                positive_interval_count=9,
                coincident_interval_count=8,
            ),
            HostPerformanceScenario(
                name="memory_pressure_reclaim",
                status="host_signals_coincident",
                valid_interval_count=9,
                expected_sample_count=10,
                coverage=0.9,
                positive_interval_count=7,
                coincident_interval_count=4,
            ),
        ],
    )
    batch = HostPerformanceBatch(
        inventory_series_count=1,
        result_count=1,
        window_start=start,
        window_end=end,
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=5,
        minimum_coverage=0.8,
        results=[
            HostPerformanceResult(
                host=identity.name,
                status="ok",
                identity=identity,
                report=report,
            )
        ],
    )

    summary, evidence = host_performance_tables(batch)
    output = StringIO()
    console = Console(file=output, width=240, force_terminal=False)
    console.print(summary)
    assert evidence is not None
    console.print(evidence)
    rendered = output.getvalue()

    assert "Linux Host System Performance Analysis" in rendered
    assert "5d" in rendered
    assert "5.00/16 cores (31.2%)" in rendered
    assert "20.0% (20.0/100.0 GiB)" in rendered
    assert "host_signals_coincident (8/9)" in rendered
    assert "0.003/s (+2/9)" in rendered
    assert "pgscan_direct:missing" in rendered
    assert "positive intervals, not event totals" in rendered


def test_cpu_scheduling_table_omits_memory_details():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    identity = HostIdentity(name="worker-a", kind="hostname", source_label="nodename")
    report = HostPerformanceReport(
        identity=identity,
        analysis_scenario="cpu_scheduling_delay",
        window_start=start,
        window_end=start + timedelta(days=1),
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=5,
        minimum_coverage=0.8,
        cpu_context=ResourceAssessment(
            resource="cpu",
            status="observation_only",
            current_capacity=8,
            observed_percentile=2,
            capacity_unit="logical_cores",
            observation_unit="busy_core_equivalents",
            percentile=95,
        ),
        signals={
            "node_pressure_cpu_waiting_seconds_total": HostSignalSummary(
                metric_name="node_pressure_cpu_waiting_seconds_total",
                unit="seconds_per_second",
                status="available",
                sample_count=9,
                expected_sample_count=10,
                coverage=0.9,
                percentile_rate=0.001,
                positive_interval_count=4,
            ),
            "node_schedstat_waiting_seconds_total": HostSignalSummary(
                metric_name="node_schedstat_waiting_seconds_total",
                unit="cpu_seconds_per_second",
                status="available",
                sample_count=9,
                expected_sample_count=10,
                coverage=0.9,
                percentile_rate=0.05,
                positive_interval_count=5,
            ),
        },
        scenarios=[
            HostPerformanceScenario(
                name="cpu_scheduling_delay",
                status="host_signals_coincident",
                valid_interval_count=9,
                expected_sample_count=10,
                coverage=0.9,
                positive_interval_count=7,
                coincident_interval_count=3,
            )
        ],
    )
    batch = HostPerformanceBatch(
        analysis_scenario="cpu_scheduling_delay",
        inventory_series_count=1,
        result_count=1,
        window_start=start,
        window_end=start + timedelta(days=1),
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=5,
        minimum_coverage=0.8,
        results=[HostPerformanceResult(host=identity.name, status="ok", report=report)],
    )

    summary, evidence = host_performance_tables(batch)
    output = StringIO()
    Console(file=output, width=160, force_terminal=False).print(summary)

    assert evidence is None
    assert "CPU Scheduling Analysis" in output.getvalue()
    assert "host_signals_coincident" in output.getvalue()
    assert "Memory available" not in output.getvalue()
    assert "OOM kills" not in output.getvalue()


def test_memory_pressure_table_omits_cpu_details():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    identity = HostIdentity(name="worker-a", kind="hostname", source_label="nodename")
    memory_signals = {}
    for metric in (
        "node_pressure_memory_waiting_seconds_total",
        "node_pressure_memory_stalled_seconds_total",
        "node_vmstat_pgscan_direct",
        "node_vmstat_pgsteal_direct",
        "node_vmstat_pgmajfault",
        "node_vmstat_pswpin",
        "node_vmstat_pswpout",
        "node_vmstat_oom_kill",
    ):
        memory_signals[metric] = HostSignalSummary(
            metric_name=metric,
            unit="events_per_second",
            status="available",
            sample_count=9,
            expected_sample_count=10,
            coverage=0.9,
            percentile_rate=0.001,
            positive_interval_count=4,
        )
    report = HostPerformanceReport(
        identity=identity,
        analysis_scenario="memory_pressure_reclaim",
        window_start=start,
        window_end=start + timedelta(days=1),
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=5,
        minimum_coverage=0.8,
        memory_context=ResourceAssessment(
            resource="memory",
            status="observation_only",
            current_capacity=100 * GIB,
            capacity_unit="bytes",
            observation_unit="nonavailable_bytes",
            percentile=95,
            supporting_observations={"available_bytes_p05": 20 * GIB, "available_ratio_p05": 0.2},
        ),
        signals=memory_signals,
        scenarios=[
            HostPerformanceScenario(
                name="memory_pressure_reclaim",
                status="host_signals_coincident",
                valid_interval_count=9,
                expected_sample_count=10,
                coverage=0.9,
                positive_interval_count=7,
                coincident_interval_count=4,
            )
        ],
    )
    batch = HostPerformanceBatch(
        analysis_scenario="memory_pressure_reclaim",
        inventory_series_count=1,
        result_count=1,
        window_start=start,
        window_end=start + timedelta(days=1),
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=5,
        minimum_coverage=0.8,
        results=[HostPerformanceResult(host=identity.name, status="ok", report=report)],
    )

    summary, evidence = host_performance_tables(batch)
    output = StringIO()
    Console(file=output, width=220, force_terminal=False).print(summary)

    assert evidence is None
    assert "Memory Pressure Analysis" in output.getvalue()
    assert "Memory available" in output.getvalue()
    assert "host_signals_coincident" in output.getvalue()
    assert "CPU busy" not in output.getvalue()
    assert "Scheduler wait" not in output.getvalue()
