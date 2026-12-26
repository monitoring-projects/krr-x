from datetime import datetime, timedelta, timezone

from robusta_krr.host import service as host_service
from robusta_krr.host.models import (
    HostIdentity,
    HostPerformanceReport,
    HostRecommendationReport,
    HostTarget,
    ResourceAssessment,
)
from robusta_krr.host.service import (
    analyze_host,
    analyze_host_performance,
    analyze_hosts,
    analyze_hosts_performance,
)


def sample_series(metric, values, timestamps):
    return {
        "metric": metric,
        "values": [[timestamp, str(value)] for timestamp, value in zip(timestamps, values)],
    }


def sample_report(host):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=300)
    identity = HostIdentity(name=host, kind="hostname", source_label="nodename")
    cpu = ResourceAssessment(
        resource="cpu",
        status="observation_only",
        capacity_unit="logical_cores",
        observation_unit="busy_core_equivalents",
        percentile=95,
    )
    memory = ResourceAssessment(
        resource="memory",
        status="observation_only",
        capacity_unit="bytes",
        observation_unit="nonavailable_bytes",
        percentile=95,
    )
    return HostRecommendationReport(
        identity=identity,
        window_start=start,
        window_end=end,
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        cpu=cpu,
        memory=memory,
    )


class FakeProvider:
    def __init__(self, timestamps):
        self.timestamps = timestamps
        self.target = HostTarget(
            identity=HostIdentity(name="worker-a", kind="hostname", source_label="nodename"),
            labels={"instance": "192.0.2.10:9100", "job": "node-exporter"},
        )

    def resolve_target(self, _host, _match_labels):
        return self.target

    def cpu_topology_series(self, *_args):
        return [sample_series({}, [4, 4], self.timestamps)]

    def cpu_mode_completeness_series(self, *_args):
        return [
            sample_series({"mode": mode, "check": check}, [value] * 2, self.timestamps)
            for mode in ("idle", "iowait", "steal")
            for check, value in (("cpu_count", 4), ("max_per_cpu_series", 1))
        ]

    def cpu_rate_series(self, *_args):
        return [
            sample_series({"mode": "idle"}, [0.5, 0.5], self.timestamps),
            sample_series({"mode": "iowait"}, [0.25, 0.25], self.timestamps),
            sample_series({"mode": "steal"}, [0.25, 0.25], self.timestamps),
        ]

    def memory_series(self, *_args):
        total = sample_series({"__name__": "node_memory_MemTotal_bytes"}, [8 * 1024**3] * 2, self.timestamps)
        available = sample_series({"__name__": "node_memory_MemAvailable_bytes"}, [2 * 1024**3] * 2, self.timestamps)
        return [total], [available]


def test_analyze_host_combines_bounded_cpu_and_memory_observations():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=300)
    timestamps = [start.timestamp(), end.timestamp()]
    report = analyze_host(
        provider=FakeProvider(timestamps),
        host="worker-a",
        match_labels={},
        start=start,
        end=end,
        step_seconds=300,
        rate_window_seconds=300,
        cpu_target_utilization=0.5,
        memory_target_utilization=0.5,
        minimum_samples=2,
        minimum_coverage=1.0,
    )

    assert report.resource_domain == "linux_host"
    assert report.identity.name == "worker-a"
    assert report.cpu.status == "needs_capacity"
    assert report.cpu.recommended_capacity == 6
    assert report.memory.status == "needs_capacity"
    assert report.memory.recommended_capacity == 12 * 1024**3


def test_analyze_hosts_is_sequential_and_retains_duplicate_and_invalid_identities(monkeypatch):
    inventory = [
        {"nodename": "worker-b", "instance": "192.0.2.12:9100", "job": "node-exporter"},
        {"nodename": "worker-a", "instance": "192.0.2.10:9100", "job": "node-a"},
        {"nodename": "worker-a", "instance": "192.0.2.11:9100", "job": "node-b"},
        {
            "node": "worker-c",
            "nodename": "worker-d",
            "instance": "192.0.2.13:9100",
            "job": "node-exporter",
        },
        {"nodename": "worker-e", "instance": "192.0.2.14:9100", "job": "node-exporter"},
        {"nodename": "worker-f", "instance": "192.0.2.14:9100", "job": "node-exporter"},
    ]

    class InventoryProvider:
        def inventory_target_labels(self, match_labels, max_targets):
            assert match_labels == {"cluster": "example"}
            assert max_targets == 8
            return inventory

    analyzed_hosts = []

    def fake_analyze_host(**kwargs):
        analyzed_hosts.append(kwargs["host"])
        return sample_report(kwargs["host"])

    monkeypatch.setattr(host_service, "analyze_host", fake_analyze_host)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    batch = analyze_hosts(
        provider=InventoryProvider(),
        match_labels={"cluster": "example"},
        start=start,
        end=start + timedelta(seconds=300),
        step_seconds=300,
        rate_window_seconds=300,
        max_targets=8,
    )

    assert analyzed_hosts == ["worker-b"]
    assert batch.inventory_series_count == 6
    assert batch.result_count == 5
    assert [(result.host, result.status) for result in batch.results] == [
        ("worker-a", "ambiguous_target"),
        ("worker-b", "ok"),
        ("worker-c", "identity_conflict"),
        ("worker-e", "ambiguous_target"),
        ("worker-f", "ambiguous_target"),
    ]
    assert len(batch.results[0].raw_labels) == 2
    assert "add --match-label" in batch.results[0].error
    assert "shared with multiple hosts" in batch.results[3].error


def test_analyze_host_performance_combines_same_window_host_signals():
    class PerformanceProvider(FakeProvider):
        def scheduler_waiting_series(self, *_args):
            return [sample_series({}, [0.0, 0.1], self.timestamps)]

        def scheduler_waiting_completeness_series(self, *_args):
            return [
                sample_series({"check": "cpu_count"}, [4, 4], self.timestamps),
                sample_series({"check": "max_per_cpu_series"}, [1, 1], self.timestamps),
            ]

        def pressure_series(self, *_args, **_kwargs):
            return [
                sample_series(
                    {"source_metric": "node_pressure_cpu_waiting_seconds_total"},
                    [0.0, 0.02],
                    self.timestamps,
                ),
                sample_series(
                    {"source_metric": "node_pressure_memory_waiting_seconds_total"},
                    [0.0, 0.03],
                    self.timestamps,
                ),
            ]

        def vmstat_series(self, *_args):
            return [
                sample_series(
                    {"source_metric": "node_vmstat_pgmajfault"},
                    [0.0, 2.0],
                    self.timestamps,
                )
            ]

    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=300)
    provider = PerformanceProvider([start.timestamp(), end.timestamp()])
    report = analyze_host_performance(
        provider=provider,
        host="worker-a",
        match_labels={},
        start=start,
        end=end,
        step_seconds=300,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=1.0,
    )

    assert report.schema_version == "1.1"
    assert report.identity.name == "worker-a"
    assert report.cpu_context.status == "observation_only"
    assert report.memory_context.status == "observation_only"
    assert report.scenarios[0].status == "host_signals_coincident"
    assert report.scenarios[1].status == "host_signals_coincident"
    assert report.scenarios[0].coincident_interval_count == 1
    assert report.scenarios[1].coincident_interval_count == 1
    assert report.signals["node_vmstat_pgmajfault"].positive_interval_count == 1


def test_analyze_host_performance_queries_only_the_selected_scenario():
    class ScopedProvider(FakeProvider):
        def __init__(self, timestamps):
            super().__init__(timestamps)
            self.calls = []

        def cpu_topology_series(self, *args):
            self.calls.append("cpu_topology")
            return super().cpu_topology_series(*args)

        def cpu_mode_completeness_series(self, *args):
            self.calls.append("cpu_completeness")
            return super().cpu_mode_completeness_series(*args)

        def cpu_rate_series(self, *args):
            self.calls.append("cpu_rates")
            return super().cpu_rate_series(*args)

        def memory_series(self, *args):
            self.calls.append("memory_context")
            return super().memory_series(*args)

        def scheduler_waiting_series(self, *_args):
            self.calls.append("scheduler_wait")
            return [sample_series({}, [0.0, 0.1], self.timestamps)]

        def scheduler_waiting_completeness_series(self, *_args):
            self.calls.append("scheduler_completeness")
            return [
                sample_series({"check": "cpu_count"}, [4, 4], self.timestamps),
                sample_series({"check": "max_per_cpu_series"}, [1, 1], self.timestamps),
            ]

        def pressure_series(self, *args, metric_names=None):
            self.calls.append(("pressure", tuple(metric_names)))
            return [sample_series({"source_metric": name}, [0.0, 0.1], self.timestamps) for name in metric_names]

        def vmstat_series(self, *_args):
            self.calls.append("vmstat")
            return [sample_series({"source_metric": "node_vmstat_pgmajfault"}, [0.0, 1.0], self.timestamps)]

    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=300)
    timestamps = [start.timestamp(), end.timestamp()]
    cpu_provider = ScopedProvider(timestamps)
    cpu_report = analyze_host_performance(
        provider=cpu_provider,
        host="worker-a",
        match_labels={},
        start=start,
        end=end,
        step_seconds=300,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=1.0,
        analysis_scenario="cpu_scheduling_delay",
    )

    assert cpu_report.analysis_scenario == "cpu_scheduling_delay"
    assert "memory_context" not in cpu_provider.calls
    assert "vmstat" not in cpu_provider.calls
    assert ("pressure", ("node_pressure_cpu_waiting_seconds_total",)) in cpu_provider.calls

    memory_provider = ScopedProvider(timestamps)
    memory_report = analyze_host_performance(
        provider=memory_provider,
        host="worker-a",
        match_labels={},
        start=start,
        end=end,
        step_seconds=300,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=1.0,
        analysis_scenario="memory_pressure_reclaim",
    )

    assert memory_report.analysis_scenario == "memory_pressure_reclaim"
    assert memory_report.cpu_context is None
    assert not {"cpu_topology", "cpu_completeness", "cpu_rates", "scheduler_wait", "scheduler_completeness"}.intersection(
        memory_provider.calls
    )
    assert ("pressure", ("node_pressure_memory_waiting_seconds_total", "node_pressure_memory_stalled_seconds_total")) in (
        memory_provider.calls
    )
    assert "vmstat" in memory_provider.calls


def sample_performance_report(host):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=300)
    identity = HostIdentity(name=host, kind="hostname", source_label="nodename")
    cpu = ResourceAssessment(
        resource="cpu",
        status="observation_only",
        capacity_unit="logical_cores",
        observation_unit="busy_core_equivalents",
        percentile=95,
    )
    memory = ResourceAssessment(
        resource="memory",
        status="observation_only",
        capacity_unit="bytes",
        observation_unit="nonavailable_bytes",
        percentile=95,
    )
    return HostPerformanceReport(
        identity=identity,
        window_start=start,
        window_end=end,
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=2,
        minimum_coverage=1.0,
        cpu_context=cpu,
        memory_context=memory,
        signals={},
        scenarios=[],
    )


def test_analyze_hosts_performance_is_sequential_and_retains_identity_issues(monkeypatch):
    inventory = [
        {"nodename": "worker-b", "instance": "192.0.2.12:9100", "job": "node-exporter"},
        {"nodename": "worker-a", "instance": "192.0.2.10:9100", "job": "node-a"},
        {"nodename": "worker-a", "instance": "192.0.2.11:9100", "job": "node-b"},
        {
            "node": "worker-c",
            "nodename": "worker-d",
            "instance": "192.0.2.13:9100",
            "job": "node-exporter",
        },
        {"nodename": "worker-e", "instance": "192.0.2.14:9100", "job": "node-exporter"},
        {"nodename": "worker-f", "instance": "192.0.2.14:9100", "job": "node-exporter"},
    ]

    class InventoryProvider:
        def inventory_target_labels(self, match_labels, max_targets):
            assert match_labels == {"cluster": "example"}
            assert max_targets == 8
            return inventory

    analyzed_hosts = []

    def fake_analyze_host_performance(**kwargs):
        analyzed_hosts.append(kwargs["host"])
        return sample_performance_report(kwargs["host"])

    monkeypatch.setattr(host_service, "analyze_host_performance", fake_analyze_host_performance)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    batch = analyze_hosts_performance(
        provider=InventoryProvider(),
        match_labels={"cluster": "example"},
        start=start,
        end=start + timedelta(seconds=300),
        step_seconds=300,
        rate_window_seconds=300,
        max_targets=8,
    )

    assert analyzed_hosts == ["worker-b"]
    assert batch.analysis_type == "system_performance"
    assert batch.inventory_series_count == 6
    assert batch.result_count == 5
    assert [(result.host, result.status) for result in batch.results] == [
        ("worker-a", "ambiguous_target"),
        ("worker-b", "ok"),
        ("worker-c", "identity_conflict"),
        ("worker-e", "ambiguous_target"),
        ("worker-f", "ambiguous_target"),
    ]
    assert len(batch.results[0].raw_labels) == 2
    assert "add --match-label" in batch.results[0].error
    assert "shared with multiple hosts" in batch.results[3].error
