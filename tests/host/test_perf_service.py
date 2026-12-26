from datetime import datetime, timedelta, timezone

import pytest

from robusta_krr.host.metrics import (
    CPU_PRESSURE_METRIC,
    PERF_COUNTER_METRICS,
    PERF_HARDWARE_METRICS,
    PERF_SCHEDULER_METRICS,
    SCHEDSTAT_WAITING_METRIC,
)
from robusta_krr.host.models import HostIdentity, HostTarget
from robusta_krr.host.perf_service import analyze_host_perf, analyze_host_perf_hardware_trend, analyze_hosts_perf


def _series(metric_name, values, cpu=None):
    labels = {"source_metric": metric_name}
    if cpu is not None:
        labels["cpu"] = str(cpu)
    return {
        "metric": labels,
        "values": [[index * 300, str(value)] for index, value in enumerate(values)],
    }


def _scheduler_series():
    return [
        _series(PERF_SCHEDULER_METRICS[0], [1, 1, 1], cpu=0),
        _series(PERF_SCHEDULER_METRICS[1], [1, 1, 1], cpu=0),
        _series(SCHEDSTAT_WAITING_METRIC, [1, 1, 1], cpu=0),
        _series(CPU_PRESSURE_METRIC, [1, 1, 1]),
    ]


class FakeProvider:
    def __init__(self, inventory=None, data=None):
        self.inventory = inventory or []
        self.data = data or _scheduler_series()
        self.calls = []
        self.targets = {}
        for labels in self.inventory:
            identity = HostIdentity(name=labels["node"], kind="hostname", source_label="node")
            self.targets[identity.name] = HostTarget(identity=identity, labels=labels)

    def inventory_target_labels(self, _match_labels, _max_targets):
        return self.inventory

    def resolve_target(self, host, _match_labels):
        if self.targets:
            return self.targets[host]
        return HostTarget(
            identity=HostIdentity(name=host, kind="hostname", source_label="nodename"),
            labels={"instance": "192.0.2.10:9100", "job": "node-exporter"},
        )

    def perf_counter_series(self, **kwargs):
        self.calls.append(kwargs)
        return self.data

    def perf_collector_inventory_series(self, *_args):
        return []


def _window():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return start, start + timedelta(seconds=600)


def test_single_host_perf_uses_only_selected_scenario_metrics():
    provider = FakeProvider()
    start, end = _window()

    report = analyze_host_perf(
        provider=provider,
        host="worker-a",
        match_labels={},
        start=start,
        end=end,
        step_seconds=300,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=0.5,
        analysis_scenario="scheduler-pressure",
        cpu_filter="0",
    )

    assert report.analysis_scenario == "scheduler-pressure"
    assert report.scenario.status == "evidence_coincident"
    assert provider.calls[0]["metric_names"] == (
        PERF_SCHEDULER_METRICS[0],
        PERF_SCHEDULER_METRICS[1],
        SCHEDSTAT_WAITING_METRIC,
        CPU_PRESSURE_METRIC,
    )
    assert provider.calls[0]["cpu_filter"] == "0"


def test_all_target_perf_is_sequential_and_keeps_one_row_per_host():
    inventory = [
        {"node": "worker-b", "instance": "192.0.2.11:9100", "job": "node-exporter"},
        {"node": "worker-a", "instance": "192.0.2.10:9100", "job": "node-exporter"},
    ]
    provider = FakeProvider(inventory=inventory)
    start, end = _window()

    batch = analyze_hosts_perf(
        provider=provider,
        match_labels={},
        start=start,
        end=end,
        step_seconds=300,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=0.5,
        analysis_scenario="scheduler-pressure",
    )

    assert [result.host for result in batch.results] == ["worker-a", "worker-b"]
    assert [kwargs["target"].identity.name for kwargs in provider.calls] == ["worker-a", "worker-b"]
    assert all(result.status == "ok" for result in batch.results)


def test_duplicate_inventory_identities_are_preserved_as_ambiguous():
    inventory = [
        {"node": "worker-a", "instance": "192.0.2.10:9100", "job": "node-exporter"},
        {"node": "worker-a", "instance": "192.0.2.11:9100", "job": "node-exporter"},
    ]
    provider = FakeProvider(inventory=inventory)
    start, end = _window()

    batch = analyze_hosts_perf(
        provider=provider,
        match_labels={},
        start=start,
        end=end,
        step_seconds=300,
        rate_window_seconds=300,
        analysis_scenario="scheduler-pressure",
    )

    assert batch.result_count == 1
    assert batch.results[0].status == "ambiguous_target"
    assert len(provider.calls) == 0


def test_hardware_trend_queries_two_bounded_windows_and_fixed_metrics():
    hardware_series = [_series(metric_name, [10, 10, 10], cpu=0) for metric_name in PERF_HARDWARE_METRICS]
    provider = FakeProvider(data=hardware_series)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    comparison_start = start + timedelta(days=1)
    report = analyze_host_perf_hardware_trend(
        provider=provider,
        host="worker-a",
        match_labels={},
        baseline_start=start,
        baseline_end=start + timedelta(seconds=600),
        comparison_start=comparison_start,
        comparison_end=comparison_start + timedelta(seconds=600),
        step_seconds=300,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=0.5,
    )

    assert len(provider.calls) == 2
    assert [call["metric_names"] for call in provider.calls] == [PERF_HARDWARE_METRICS] * 2
    assert len(report.metrics) == len(PERF_HARDWARE_METRICS)
    assert set(PERF_COUNTER_METRICS).issuperset(set(PERF_HARDWARE_METRICS))


def test_hardware_trend_rejects_overlapping_windows_before_querying():
    provider = FakeProvider()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="must not overlap"):
        analyze_host_perf_hardware_trend(
            provider=provider,
            host="worker-a",
            match_labels={},
            baseline_start=start,
            baseline_end=start + timedelta(days=1),
            comparison_start=start + timedelta(days=1),
            comparison_end=start + timedelta(days=2),
            step_seconds=300,
            rate_window_seconds=300,
        )
    assert provider.calls == []
