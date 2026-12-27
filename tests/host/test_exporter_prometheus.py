from robusta_krr.host.exporter_prometheus import (
    HostExporterPrometheusProvider,
    build_ebpf_histogram_query,
    build_ebpf_llc_rate_query,
    build_family_inventory_query,
    build_pcp_io_pressure_query,
    build_target_health_query,
)
from robusta_krr.host.models import HostIdentity


def test_exporter_target_and_family_queries_filter_the_metrics_port():
    health = build_target_health_query(44322, {"job": "pcp-job"}, max_targets=8)
    family = build_family_inventory_query(("disk_dev_aveq", "disk_dev_inflight"), 44322, {"job": "pcp-job"})

    assert health == 'topk(9, up{job="pcp-job",instance=~".*:44322"})'
    assert "count by (source_metric, instance, job)" in family
    assert 'disk_dev_aveq{job="pcp-job",instance=~".*:44322"}' in family
    assert '"disk_dev_inflight"' in family


def test_pcp_io_query_rates_only_verified_counters_and_preserves_dimensions():
    query = build_pcp_io_pressure_query(44322, {"job": "pcp-job"}, 300)

    assert 'kernel_all_pressure_io_some_avg{job="pcp-job",instance=~".*:44322",instname="5 minute"}' in query
    assert 'rate(disk_dev_aveq{job="pcp-job",instance=~".*:44322"}[300s])' in query
    assert 'rate(disk_dev_read_bytes{job="pcp-job",instance=~".*:44322"}[300s])' in query
    assert 'disk_dev_inflight{job="pcp-job",instance=~".*:44322"}' in query
    assert "rate(kernel_all_pressure_io_some_avg" not in query


def test_ebpf_histogram_query_rates_buckets_before_quantile_without_dropping_labels():
    query = build_ebpf_histogram_query(
        "block-io-latency",
        9435,
        {"job": "ebpf-job"},
        rate_window_seconds=300,
        quantile=0.95,
    )

    assert "histogram_quantile(0.95, rate(ebpf_exporter_bio_latency_seconds_bucket" in query
    assert "rate(ebpf_exporter_bio_latency_seconds_count" in query
    assert 'instance=~".*:9435"' in query
    assert "sum by" not in query


def test_ebpf_listener_query_has_two_distinct_histogram_probes():
    query = build_ebpf_histogram_query("tcp-listener-pressure", 9435, {}, rate_window_seconds=300, quantile=0.95)

    assert "ebpf_exporter_accept_latency_seconds_bucket" in query
    assert "ebpf_exporter_tcp_syn_backlog_bucket" in query


def test_llc_rate_query_keeps_each_event_on_its_original_cpu_series():
    query = build_ebpf_llc_rate_query(9435, {"job": "ebpf-job"}, 60)

    assert 'rate(ebpf_exporter_llc_references_total{job="ebpf-job",instance=~".*:9435"}[60s])' in query
    assert 'rate(ebpf_exporter_llc_misses_total{job="ebpf-job",instance=~".*:9435"}[60s])' in query
    assert 'source_metric", "llc_references_per_cpu"' in query


class InventoryClient:
    def __init__(self, queries):
        self.queries = queries
        self.last_infos = []
        self.last_warnings = []

    def query(self, expression):
        self.queries.append(expression)
        if "up{" in expression:
            return [
                {
                    "metric": {"instance": "192.0.2.10:9435", "job": "ebpf-job"},
                    "value": [1, "1"],
                }
            ]
        if expression.startswith("kernel_all_load"):
            return []
        if "kube_pod_info" in expression:
            return [
                {
                    "metric": {
                        "namespace": "exporter-ns",
                        "pod": "exporter-a",
                        "pod_ip": "192.0.2.10",
                        "node": "worker-a",
                    }
                }
            ]
        return []


def test_ebpf_target_maps_pod_ip_to_unique_node_using_prometheus_only():
    queries = []
    provider = HostExporterPrometheusProvider(InventoryClient(queries))

    targets = provider.inventory_targets(
        exporter="ebpf",
        target_port=9435,
        match_labels={"job": "ebpf-job"},
        max_targets=8,
        namespace="exporter-ns",
    )

    assert len(targets) == 1
    assert targets[0].identity == HostIdentity(
        name="worker-a",
        kind="hostname",
        source_label="kube_pod_info.node",
        aliases=["192.0.2.10"],
        raw_labels={
            "namespace": "exporter-ns",
            "pod": "exporter-a",
            "pod_ip": "192.0.2.10",
            "node": "worker-a",
        },
    )
    assert targets[0].identity_status == "resolved"
    assert 'kube_pod_info{namespace="exporter-ns"}' in queries[-1]


def test_ebpf_target_refuses_missing_or_duplicate_pod_ip_mappings():
    class PodClient(InventoryClient):
        def __init__(self, pod_rows):
            super().__init__([])
            self.pod_rows = pod_rows

        def query(self, expression):
            if "up{" in expression:
                return [
                    {
                        "metric": {"instance": "192.0.2.10:9435", "job": "ebpf-job"},
                        "value": [1, "1"],
                    }
                ]
            if "kube_pod_info" in expression:
                return self.pod_rows
            return []

    def row(node):
        return {
            "metric": {
                "namespace": "exporter-ns",
                "pod_ip": "192.0.2.10",
                "node": node,
            }
        }

    missing = HostExporterPrometheusProvider(PodClient([])).inventory_targets(
        "ebpf", 9435, {}, 8, namespace="exporter-ns"
    )[0]
    duplicate = HostExporterPrometheusProvider(PodClient([row("worker-a"), row("worker-b")])).inventory_targets(
        "ebpf", 9435, {}, 8, namespace="exporter-ns"
    )[0]

    assert missing.identity is None
    assert missing.identity_status == "unmapped"
    assert duplicate.identity is None
    assert duplicate.identity_status == "ambiguous"


def test_pcp_identity_uses_metadata_host_label_and_falls_back_explicitly():
    class PcpClient:
        def __init__(self, with_hostname):
            self.with_hostname = with_hostname

        def query(self, expression):
            if "up{" in expression:
                return [
                    {
                        "metric": {"instance": "192.0.2.11:44322", "job": "pcp-job"},
                        "value": [1, "1"],
                    }
                ]
            if expression.startswith("kernel_all_load"):
                if self.with_hostname:
                    return [
                        {
                            "metric": {
                                "instance": "192.0.2.11:44322",
                                "job": "pcp-job",
                                "hostname": "worker-b",
                            }
                        }
                    ]
            return []

    mapped = HostExporterPrometheusProvider(PcpClient(True)).inventory_targets("pcp", 44322, {}, 8)[0]
    fallback = HostExporterPrometheusProvider(PcpClient(False)).inventory_targets("pcp", 44322, {}, 8)[0]

    assert mapped.identity.name == "worker-b"
    assert mapped.identity_status == "resolved"
    assert fallback.identity.name == "192.0.2.11"
    assert fallback.identity_status == "instance_fallback"
