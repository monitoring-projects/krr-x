from datetime import datetime, timedelta, timezone

from robusta_krr.host import service as host_service
from robusta_krr.host.models import HostIdentity, HostRecommendationReport, HostTarget, ResourceAssessment
from robusta_krr.host.service import analyze_host, analyze_hosts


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
