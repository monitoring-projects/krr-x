from datetime import datetime, timezone

from robusta_krr.host.models import (
    HostIdentity,
    HostPerfBatch,
    HostPerfCollectorFamilyStatus,
    HostPerfCollectorStatusBatch,
    HostPerfCollectorStatusReport,
    HostPerfCollectorStatusResult,
    HostPerfMetricSummary,
    HostPerfReport,
    HostPerfResult,
    HostPerfScenarioSummary,
    HostPerfTrendBatch,
    HostPerfTrendMetricSummary,
    HostPerfTrendReport,
    HostPerfTrendResult,
)
from robusta_krr.host.perf_table import print_host_perf_status_table, print_host_perf_table, print_host_perf_trend_table


def _identity():
    return HostIdentity(name="worker-a", kind="hostname", source_label="nodename")


def test_perf_scenario_table_shows_coincidence_and_only_perf_counter_summaries(capsys):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    report = HostPerfReport(
        analysis_scenario="scheduler-pressure",
        identity=_identity(),
        window_start=now,
        window_end=now,
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=1,
        minimum_coverage=0.5,
        metrics={
            "node_perf_cpu_migrations_total": HostPerfMetricSummary(
                metric_name="node_perf_cpu_migrations_total",
                unit="events_per_second_per_cpu",
                status="available",
                series_count=1,
                cpu_series_count=1,
                sample_count=1,
                expected_sample_count=1,
                coverage=1.0,
                percentile_rate=2.0,
            )
        },
        scenario=HostPerfScenarioSummary(
            name="scheduler-pressure",
            status="evidence_coincident",
            valid_sample_count=1,
            expected_sample_count=1,
            coverage=1.0,
            positive_sample_count=1,
            coincident_sample_count=1,
        ),
    )
    batch = HostPerfBatch(
        analysis_scenario="scheduler-pressure",
        inventory_series_count=1,
        result_count=1,
        window_start=now,
        window_end=now,
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=1,
        minimum_coverage=0.5,
        results=[HostPerfResult(host="worker-a", status="ok", report=report)],
    )

    print_host_perf_table(batch)
    output = " ".join(capsys.readouterr().out.split())
    assert "coincident" in output
    assert "1/1" in output
    assert "migrations=2" in output


def test_perf_trend_table_shows_same_event_change(capsys):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    metric = HostPerfTrendMetricSummary(
        metric_name="node_perf_instructions_total",
        unit="events_per_second_per_cpu",
        status="available",
        common_cpu_series_count=4,
        baseline_percentile_rate=100.0,
        comparison_percentile_rate=125.0,
        delta_rate=25.0,
        change_percent=25.0,
        baseline_coverage=1.0,
        comparison_coverage=1.0,
    )
    report = HostPerfTrendReport(
        identity=_identity(),
        baseline_start=now,
        baseline_end=now,
        comparison_start=now,
        comparison_end=now,
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=1,
        minimum_coverage=0.5,
        metrics={"node_perf_instructions_total": metric},
    )
    batch = HostPerfTrendBatch(
        inventory_series_count=1,
        result_count=1,
        baseline_start=now,
        baseline_end=now,
        comparison_start=now,
        comparison_end=now,
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=1,
        minimum_coverage=0.5,
        results=[HostPerfTrendResult(host="worker-a", status="ok", report=report)],
    )

    print_host_perf_trend_table(batch)
    output = " ".join(capsys.readouterr().out.split())
    assert "instructions" in output
    assert "100/125" in output
    assert "+25.0%" in output
    assert "common CPUs" in output


def test_perf_status_table_shows_collector_and_family_presence(capsys):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    report = HostPerfCollectorStatusReport(
        identity=_identity(),
        checked_at=now,
        status="available",
        success=True,
        families={
            "node_perf_cpu_migrations_total": HostPerfCollectorFamilyStatus(
                metric_name="node_perf_cpu_migrations_total",
                status="available",
                series_count=4,
                cpu_series_count=4,
            ),
            "node_perf_instructions_total": HostPerfCollectorFamilyStatus(
                metric_name="node_perf_instructions_total",
                status="missing",
            ),
        },
    )
    batch = HostPerfCollectorStatusBatch(
        inventory_series_count=1,
        result_count=1,
        checked_at=now,
        results=[HostPerfCollectorStatusResult(host="worker-a", status="ok", report=report)],
    )

    print_host_perf_status_table(batch)
    output = " ".join(capsys.readouterr().out.split())
    assert "available" in output
    assert "yes" in output
    assert "1/2" in output
    assert "instructions:miss" in output
