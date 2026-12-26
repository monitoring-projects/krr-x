from datetime import datetime, timedelta, timezone

import pytest

from robusta_krr.host.models import HostIdentity, HostTarget
from robusta_krr.host.metrics import CPU_PRESSURE_METRIC, MEMORY_PRESSURE_METRICS
from robusta_krr.host.prometheus import HostPrometheusProvider


def test_performance_queries_use_fixed_metric_families_and_target_labels():
    class QueryClient:
        def __init__(self):
            self.calls = []

        def query_range(self, query, start, end, step_seconds, max_points):
            self.calls.append((query, start, end, step_seconds, max_points))
            return []

    target = HostTarget(
        identity=HostIdentity(name="worker-a", kind="hostname", source_label="nodename"),
        labels={"instance": "192.0.2.10:9100", "job": "node-exporter"},
    )
    client = QueryClient()
    provider = HostPrometheusProvider(client)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=300)

    provider.scheduler_waiting_series(target, {}, start, end, 300, 300, 10)
    provider.scheduler_waiting_completeness_series(target, {}, start, end, 300, 300, 10)
    provider.pressure_series(target, {}, start, end, 300, 300, 10)
    provider.vmstat_series(target, {}, start, end, 300, 300, 10)

    selector = '{instance="192.0.2.10:9100",job="node-exporter"}'
    per_cpu = "count by (cpu) (rate(node_schedstat_waiting_seconds_total{}[300s]))".format(selector)
    pressure_names = (
        "node_pressure_cpu_waiting_seconds_total",
        "node_pressure_memory_waiting_seconds_total",
        "node_pressure_memory_stalled_seconds_total",
    )
    vmstat_names = (
        "node_vmstat_pgscan_direct",
        "node_vmstat_pgsteal_direct",
        "node_vmstat_pgmajfault",
        "node_vmstat_pswpin",
        "node_vmstat_pswpout",
        "node_vmstat_oom_kill",
    )
    pressure_query = " or ".join(
        'label_replace(rate({}{}[300s]), "source_metric", "{}", "__name__", ".*")'.format(name, selector, name)
        for name in pressure_names
    )
    vmstat_query = " or ".join(
        'label_replace(rate({}{}[300s]), "source_metric", "{}", "__name__", ".*")'.format(name, selector, name)
        for name in vmstat_names
    )
    expected = [
        "sum(rate(node_schedstat_waiting_seconds_total{}[300s]))".format(selector),
        (
            'count by (check) (label_replace({}, "check", "cpu_count", "cpu", ".*")) '
            'or max by (check) (label_replace({}, "check", "max_per_cpu_series", "cpu", ".*"))'
        ).format(per_cpu, per_cpu),
        pressure_query,
        vmstat_query,
    ]

    assert [call[0] for call in client.calls] == expected
    assert all(call[1:] == (start, end, 300, 10) for call in client.calls)


def test_pressure_query_can_select_only_fixed_allow_list_members():
    class QueryClient:
        def __init__(self):
            self.calls = []

        def query_range(self, query, *_args):
            self.calls.append(query)
            return []

    target = HostTarget(
        identity=HostIdentity(name="worker-a", kind="hostname", source_label="nodename"),
        labels={"instance": "192.0.2.10:9100", "job": "node-exporter"},
    )
    client = QueryClient()
    provider = HostPrometheusProvider(client)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=300)

    provider.pressure_series(target, {}, start, end, 300, 300, 10, metric_names=(CPU_PRESSURE_METRIC,))
    assert client.calls == [
        'label_replace(rate({}{{instance="192.0.2.10:9100",job="node-exporter"}}[300s]), '
        '"source_metric", "{}", "__name__", ".*")'.format(CPU_PRESSURE_METRIC, CPU_PRESSURE_METRIC)
    ]

    with pytest.raises(ValueError, match="fixed allow-list"):
        provider.pressure_series(target, {}, start, end, 300, 300, 10, metric_names=("node_uname_info",))
    with pytest.raises(ValueError, match="fixed allow-list"):
        provider.pressure_series(target, {}, start, end, 300, 300, 10, metric_names=())

    assert all(name not in client.calls[0] for name in MEMORY_PRESSURE_METRICS)
