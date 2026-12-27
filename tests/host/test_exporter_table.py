from datetime import datetime, timedelta, timezone

from rich.console import Console

from robusta_krr.host.exporter_models import (
    HostExporterBatch,
    HostExporterReport,
    HostExporterResult,
    HostExporterScenarioSummary,
    HostExporterSignalSummary,
)
from robusta_krr.host.exporter_table import host_exporter_table
from robusta_krr.host.models import HostIdentity


def _report(scenario, signals, comparison=False):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(minutes=10)
    return HostExporterReport(
        exporter="ebpf",
        analysis_scenario=scenario,
        identity=HostIdentity(name="worker-a", kind="hostname", source_label="node"),
        target_instance="192.0.2.10:9435",
        target_job="ebpf-job",
        target_up=True,
        window_start=start,
        window_end=end,
        comparison_start=end + timedelta(minutes=5) if comparison else None,
        comparison_end=end + timedelta(minutes=15) if comparison else None,
        step_seconds=60,
        rate_window_seconds=300,
        quantile=0.95,
        minimum_samples=2,
        minimum_coverage=0.5,
        signals=signals,
        scenario=HostExporterScenarioSummary(
            name=scenario,
            status="activity_observed",
            valid_sample_count=10,
            expected_sample_count=11,
            coverage=0.9,
        ),
    )


def test_block_io_table_keeps_device_and_operation_visible():
    labels = {
        "instance": "192.0.2.10:9435",
        "job": "ebpf-job",
        "device": "nvme0n1",
        "operation": "read",
    }
    signals = [
        HostExporterSignalSummary(
            name="block_io_p95",
            metric_name="ebpf_exporter_bio_latency_seconds_bucket",
            operation="histogram_quantile",
            unit="seconds",
            semantics_source="metadata+source",
            status="available",
            labels=labels,
            sample_count=10,
            expected_sample_count=11,
            coverage=0.9,
            p95=0.002,
        ),
        HostExporterSignalSummary(
            name="block_io_events_per_second",
            metric_name="ebpf_exporter_bio_latency_seconds_count",
            operation="histogram_event_rate",
            unit="events_per_second",
            semantics_source="metadata",
            status="available",
            labels=labels,
            sample_count=10,
            expected_sample_count=11,
            coverage=0.9,
            p95=2.0,
        ),
    ]
    batch = HostExporterBatch(
        exporter="ebpf",
        analysis_scenario="block-io-latency",
        inventory_series_count=1,
        result_count=1,
        window_start=datetime(2026, 1, 1, tzinfo=timezone.utc),
        window_end=datetime(2026, 1, 1, 0, 10, tzinfo=timezone.utc),
        step_seconds=60,
        rate_window_seconds=300,
        quantile=0.95,
        minimum_samples=2,
        minimum_coverage=0.5,
        results=[
            HostExporterResult(
                host="worker-a",
                status="ok",
                identity=HostIdentity(name="worker-a", kind="hostname", source_label="node"),
                report=_report("block-io-latency", signals),
            )
        ],
    )
    console = Console(width=100, record=True)
    console.print(host_exporter_table(batch))
    rendered = console.export_text()

    assert "nvme0n1" in rendered
    assert "operation=read" in rendered
    assert "0.002 seconds" in rendered
    assert "2 events/s" in rendered


def test_llc_trend_table_shows_matched_window_rates_and_cpu():
    signal = HostExporterSignalSummary(
        name="llc_references_per_cpu",
        metric_name="ebpf_exporter_llc_references_total",
        operation="counter_rate",
        unit="events_per_second_per_cpu",
        semantics_source="exporter_source",
        status="available",
        labels={"cpu": "2"},
        baseline_sample_count=10,
        baseline_expected_sample_count=10,
        baseline_coverage=1,
        comparison_sample_count=10,
        comparison_expected_sample_count=10,
        comparison_coverage=1,
        baseline_p95=10,
        comparison_p95=20,
        change_percent=100,
    )
    batch = HostExporterBatch(
        exporter="ebpf",
        analysis_scenario="llc-trend",
        inventory_series_count=1,
        result_count=1,
        window_start=datetime(2026, 1, 1, tzinfo=timezone.utc),
        window_end=datetime(2026, 1, 1, 0, 10, tzinfo=timezone.utc),
        comparison_start=datetime(2026, 1, 1, 0, 15, tzinfo=timezone.utc),
        comparison_end=datetime(2026, 1, 1, 0, 25, tzinfo=timezone.utc),
        step_seconds=60,
        rate_window_seconds=300,
        quantile=0.95,
        minimum_samples=2,
        minimum_coverage=0.5,
        results=[
            HostExporterResult(
                host="worker-a",
                status="ok",
                identity=HostIdentity(name="worker-a", kind="hostname", source_label="node"),
                report=_report("llc-trend", [signal], comparison=True),
            )
        ],
    )
    console = Console(width=100, record=True)
    console.print(host_exporter_table(batch))
    rendered = console.export_text()

    assert "cpu=2" in rendered
    assert "10/s" in rendered
    assert "20/s" in rendered
    assert "+100.0%" in rendered
