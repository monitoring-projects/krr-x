from datetime import datetime, timedelta, timezone
from io import StringIO

from rich.console import Console

from robusta_krr.host.models import (
    HostIdentity,
    HostRecommendationBatch,
    HostRecommendationReport,
    HostRecommendationResult,
    ResourceAssessment,
)
from robusta_krr.host.table import host_recommendation_table

GIB = 1024**3


def test_host_table_uses_krr_rich_style_and_host_resource_columns():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    identity = HostIdentity(name="worker-a", kind="hostname", source_label="nodename")
    report = HostRecommendationReport(
        identity=identity,
        window_start=start,
        window_end=start + timedelta(seconds=300),
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        cpu=ResourceAssessment(
            resource="cpu",
            status="observation_only",
            current_capacity=8,
            capacity_unit="logical_cores",
            observed_percentile=1.25,
            observation_unit="busy_core_equivalents",
            percentile=95,
            sample_count=2,
            expected_sample_count=2,
            coverage=1.0,
        ),
        memory=ResourceAssessment(
            resource="memory",
            status="observation_only",
            current_capacity=8 * GIB,
            capacity_unit="bytes",
            observed_percentile=3 * GIB,
            observation_unit="nonavailable_bytes",
            percentile=95,
            sample_count=2,
            expected_sample_count=2,
            coverage=1.0,
        ),
    )
    batch = HostRecommendationBatch(
        inventory_series_count=1,
        result_count=1,
        results=[
            HostRecommendationResult(
                host="worker-a",
                status="ok",
                identity=identity,
                report=report,
            )
        ],
    )

    output = StringIO()
    Console(file=output, width=180, color_system=None).print(host_recommendation_table(batch))
    rendered = output.getvalue()

    assert "Linux Host CPU and Memory Recommendations" in rendered
    assert "CPU p95 / capacity" in rendered
    assert "Memory recommended" in rendered
    assert "worker-a" in rendered
    assert "1.25 / 8.00 cores" in rendered
    assert "3.00 / 8.00 GiB" in rendered
    assert "observation_only (100.0%)" in rendered
    assert "window=300s" in rendered


def test_host_table_renders_downsize_candidates_and_reducible_amounts():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    identity = HostIdentity(name="worker-a", kind="hostname", source_label="nodename")
    report = HostRecommendationReport(
        identity=identity,
        window_start=start,
        window_end=start + timedelta(days=7),
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        cpu=ResourceAssessment(
            resource="cpu",
            status="can_downsize",
            current_capacity=8,
            required_capacity=2,
            recommended_capacity=2,
            additional_capacity=0,
            reducible_capacity=6,
            capacity_unit="logical_cores",
            observed_percentile=1,
            observation_unit="busy_core_equivalents",
            percentile=95,
            sample_count=2017,
            expected_sample_count=2017,
            coverage=1.0,
        ),
        memory=ResourceAssessment(
            resource="memory",
            status="can_downsize",
            current_capacity=8 * GIB,
            required_capacity=4 * GIB,
            recommended_capacity=4 * GIB,
            additional_capacity=0,
            reducible_capacity=4 * GIB,
            capacity_unit="bytes",
            observed_percentile=2 * GIB,
            observation_unit="nonavailable_bytes",
            percentile=95,
            sample_count=2017,
            expected_sample_count=2017,
            coverage=1.0,
        ),
    )
    batch = HostRecommendationBatch(
        inventory_series_count=1,
        result_count=1,
        results=[HostRecommendationResult(host="worker-a", status="ok", identity=identity, report=report)],
    )

    output = StringIO()
    Console(file=output, width=180, color_system=None).print(host_recommendation_table(batch))
    rendered = output.getvalue()

    assert "window=7d" in rendered
    assert "can_downsize (100.0%)" in rendered
    assert "2.00 cores" in rendered
    assert "4.00 GiB" in rendered


def test_host_table_keeps_inventory_errors_visible():
    batch = HostRecommendationBatch(
        inventory_series_count=1,
        result_count=1,
        results=[
            HostRecommendationResult(
                host="worker-a",
                status="ambiguous_target",
                error="multiple target series",
            )
        ],
    )

    output = StringIO()
    Console(file=output, width=180, color_system=None).print(host_recommendation_table(batch))

    assert "ambiguous_target" in output.getvalue()
    assert "multiple target series" in output.getvalue()
