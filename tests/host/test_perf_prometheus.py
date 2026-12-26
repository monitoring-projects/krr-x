from datetime import datetime, timedelta, timezone

import pytest

from robusta_krr.host.metrics import (
    CPU_PRESSURE_METRIC,
    PERF_COUNTER_METRICS,
    PERF_HARDWARE_METRICS,
    PERF_SCHEDULER_METRICS,
)
from robusta_krr.host.models import HostIdentity, HostTarget
from robusta_krr.host.prometheus import HostPrometheusProvider


class FakeClient:
    def __init__(self):
        self.range_calls = []
        self.instant_calls = []

    def query_range(self, query, start, end, step_seconds, max_points):
        self.range_calls.append((query, start, end, step_seconds, max_points))
        return []

    def query(self, query):
        self.instant_calls.append(query)
        return []


def _target():
    return HostTarget(
        identity=HostIdentity(name="worker-a", kind="hostname", source_label="nodename"),
        labels={"instance": "192.0.2.10:9100", "job": "node-exporter"},
    )


def test_perf_counter_query_is_fixed_and_cpu_filter_does_not_hide_host_signals():
    client = FakeClient()
    provider = HostPrometheusProvider(client)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(minutes=10)

    provider.perf_counter_series(
        target=_target(),
        match_labels={},
        start=start,
        end=end,
        step_seconds=300,
        rate_window_seconds=300,
        max_points=10,
        metric_names=(PERF_SCHEDULER_METRICS[1], CPU_PRESSURE_METRIC),
        cpu_filter="3",
    )

    query = client.range_calls[0][0]
    perf_branch, pressure_branch = query.split(" or ")
    assert 'node_perf_cpu_migrations_total{instance="192.0.2.10:9100",job="node-exporter",cpu="3"}' in perf_branch
    assert 'node_pressure_cpu_waiting_seconds_total{instance="192.0.2.10:9100",job="node-exporter"}' in pressure_branch
    assert 'source_metric", "node_perf_cpu_migrations_total"' in perf_branch


@pytest.mark.parametrize(
    "metric_names",
    [(), ("node_perf_unknown_total",), ("node_perf_cpu_migrations_total", "node_perf_cpu_migrations_total")],
)
def test_perf_counter_query_rejects_unapproved_metric_names(metric_names):
    provider = HostPrometheusProvider(FakeClient())
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="fixed allow-list"):
        provider.perf_counter_series(
            target=_target(),
            match_labels={},
            start=start,
            end=start + timedelta(minutes=10),
            step_seconds=300,
            rate_window_seconds=300,
            max_points=10,
            metric_names=metric_names,
        )


def test_perf_status_query_checks_collector_health_and_supported_event_families():
    client = FakeClient()
    provider = HostPrometheusProvider(client)

    provider.perf_collector_inventory_series(_target(), {})

    query = client.instant_calls[0]
    assert 'node_scrape_collector_success{instance="192.0.2.10:9100",job="node-exporter",collector="perf"}' in query
    for metric_name in PERF_COUNTER_METRICS:
        assert metric_name in query
    assert len(PERF_HARDWARE_METRICS) == 5
