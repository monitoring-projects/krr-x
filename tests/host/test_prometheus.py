import json
from datetime import datetime, timedelta, timezone

import pytest
import requests

from robusta_krr.host.models import HostIdentity, HostTarget
from robusta_krr.host.prometheus import (
    AmbiguousHostTarget,
    HostInventoryLimitExceeded,
    HostPrometheusProvider,
    HostTargetNotFound,
    PrometheusReadClient,
    PrometheusReadError,
    build_host_discovery_query,
    build_host_inventory_query,
    build_target_selector,
    parse_match_label,
)


class FakeResponse:
    def __init__(self, body, error=None, headers=None):
        self.body = body
        self.error = error
        self.headers = headers or {}

    def raise_for_status(self):
        if self.error:
            raise self.error

    def iter_content(self, chunk_size):
        payload = json.dumps(self.body).encode("utf-8")
        for offset in range(0, len(payload), chunk_size):
            yield payload[offset : offset + chunk_size]

    def close(self):
        pass


class FakeSession:
    def __init__(self, responses):
        self.headers = {}
        self.responses = list(responses)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)


def target():
    identity = HostIdentity(name="worker-a", kind="hostname", source_label="nodename")
    return HostTarget(identity=identity, labels={"instance": "192.0.2.10:9100", "job": "node-exporter"})


def test_discovery_query_uses_common_labels_and_escapes_regex():
    query = build_host_discovery_query("worker.a", {"cluster": "example"})

    assert 'node_uname_info{cluster="example",node="worker.a"}' in query
    assert 'node_uname_info{cluster="example",nodename="worker.a"}' in query
    assert r'instance=~"^worker\\.a\\s*(?:\\([^()]+\\))?(:[0-9]+)?$"' in query


def test_discovery_query_handles_bracketed_ipv6():
    query = build_host_discovery_query("[2001:db8::1]:9100", {})

    assert 'instance="[2001:db8::1]:9100"' in query
    assert r'instance=~"^\\[2001:db8::1\\]\\s*(?:\\([^()]+\\))?(:[0-9]+)?$"' in query


def test_discovery_query_matches_hostname_and_ip_combined_values():
    hostname_query = build_host_discovery_query("worker-a (192.0.2.10)", {})
    ip_query = build_host_discovery_query("192.0.2.10", {})

    assert 'node="worker-a (192.0.2.10)"' in hostname_query
    assert "worker-a" in hostname_query
    assert "192.0.2.10" in ip_query


def test_target_selector_uses_job_instance_and_additional_exact_labels():
    selector = build_target_selector(target(), {"cluster": "example"})

    assert selector == '{cluster="example",instance="192.0.2.10:9100",job="node-exporter"}'


def test_target_selector_rejects_conflicting_labels():
    with pytest.raises(AmbiguousHostTarget):
        build_target_selector(target(), {"job": "another-job"})


def test_match_label_parser_accepts_exact_values_and_rejects_invalid_syntax():
    assert parse_match_label("cluster=example") == ("cluster", "example")
    with pytest.raises(ValueError):
        parse_match_label("not-a-label")
    with pytest.raises(ValueError):
        parse_match_label("cluster=")
    with pytest.raises(ValueError, match="metric-name or CPU"):
        parse_match_label("mode=idle")


def test_read_client_uses_get_with_timeout_and_tls_verification():
    session = FakeSession([FakeResponse({"status": "success", "data": {"result": []}})])
    client = PrometheusReadClient("https://metrics.example", {"Authorization": "Bearer test"}, session=session)

    assert client.query("up") == []
    url, kwargs = session.calls[0]
    assert url == "https://metrics.example/api/v1/query"
    assert kwargs["params"] == {"query": "up"}
    assert kwargs["timeout"] == 20
    assert kwargs["verify"] is True
    assert kwargs["stream"] is True
    assert session.headers["Authorization"] == "Bearer test"


def test_read_client_rejects_responses_over_the_byte_budget():
    session = FakeSession([FakeResponse({"status": "success", "data": {"result": [], "extra": "x" * 128}})])
    client = PrometheusReadClient("http://metrics.example", max_response_bytes=64, session=session)

    with pytest.raises(PrometheusReadError, match="byte limit"):
        client.query("up")


def test_read_client_rejects_query_ranges_over_point_budget_without_request():
    session = FakeSession([])
    client = PrometheusReadClient("http://metrics.example", session=session)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=30)

    with pytest.raises(ValueError, match="above the configured limit"):
        client.query_range("up", start, end, step_seconds=10, max_points=3)
    assert session.calls == []


def test_read_client_reports_http_and_api_errors():
    http_session = FakeSession([FakeResponse({}, requests.HTTPError("bad status"))])
    http_client = PrometheusReadClient("http://metrics.example", session=http_session)
    with pytest.raises(PrometheusReadError, match="request failed"):
        http_client.query("up")

    api_session = FakeSession([FakeResponse({"status": "error", "error": "bad query"})])
    api_client = PrometheusReadClient("http://metrics.example", session=api_session)
    with pytest.raises(PrometheusReadError, match="bad query"):
        api_client.query("up")


def test_provider_rejects_multiple_target_matches():
    class MultipleTargetClient:
        def query(self, _query):
            return [
                {"metric": {"instance": "192.0.2.10:9100", "nodename": "worker-a", "job": "node-a"}},
                {"metric": {"instance": "192.0.2.10:9100", "nodename": "worker-a", "job": "node-b"}},
            ]

    provider = HostPrometheusProvider(MultipleTargetClient())
    with pytest.raises(AmbiguousHostTarget):
        provider.resolve_target("worker-a", {})


def test_provider_requires_selected_target_to_be_up():
    class TargetClient:
        def __init__(self, up_value):
            self.up_value = up_value
            self.queries = []

        def query(self, query):
            self.queries.append(query)
            if query.startswith("node_uname_info"):
                return [
                    {
                        "metric": {
                            "instance": "192.0.2.10:9100",
                            "nodename": "worker-a",
                            "job": "node-exporter",
                        }
                    }
                ]
            return [{"value": [0, str(self.up_value)]}]

    healthy_client = TargetClient(1)
    target_result = HostPrometheusProvider(healthy_client).resolve_target("worker-a", {})
    assert target_result.identity.name == "worker-a"
    assert healthy_client.queries[-1] == 'up{instance="192.0.2.10:9100",job="node-exporter"}'

    with pytest.raises(HostTargetNotFound, match="down"):
        HostPrometheusProvider(TargetClient(0)).resolve_target("worker-a", {})


def test_host_inventory_query_is_bounded_and_filters_exact_labels():
    query = build_host_inventory_query({"cluster": "example"}, max_targets=64)

    assert query == 'topk(65, node_uname_info{cluster="example"})'
    with pytest.raises(ValueError, match="must not exceed 256"):
        build_host_inventory_query({}, max_targets=257)


def test_provider_inventory_returns_raw_target_labels_and_rejects_over_cap():
    class InventoryClient:
        def __init__(self, results):
            self.results = results
            self.queries = []

        def query(self, query):
            self.queries.append(query)
            return self.results

    one_target = {"metric": {"instance": "192.0.2.10:9100", "nodename": "worker-a", "job": "node-exporter"}}
    client = InventoryClient([one_target])
    provider = HostPrometheusProvider(client)

    assert provider.inventory_target_labels({}, max_targets=1) == [one_target["metric"]]
    assert client.queries == ["topk(2, node_uname_info)"]

    another_target = {"metric": {"instance": "192.0.2.11:9100", "nodename": "worker-b", "job": "node-exporter"}}
    with pytest.raises(HostInventoryLimitExceeded, match="exceeds --max-targets=1"):
        HostPrometheusProvider(InventoryClient([one_target, another_target])).inventory_target_labels({}, max_targets=1)


def test_cpu_topology_query_uses_an_exact_target_selector():
    class QueryClient:
        def __init__(self):
            self.queries = []

        def query_range(self, query, start, end, step_seconds, max_points):
            self.queries.append(query)
            return [{"values": [[start.timestamp(), "4"], [end.timestamp(), "4"]]}]

    client = QueryClient()
    provider = HostPrometheusProvider(client)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=300)

    assert provider.cpu_topology_series(target(), {}, start, end, 300, 10)
    assert client.queries == [
        'count(count by (cpu) (node_cpu_seconds_total{instance="192.0.2.10:9100",job="node-exporter",mode="idle"}))'
    ]


def test_cpu_mode_completeness_query_counts_missing_and_duplicate_sources():
    class QueryClient:
        def __init__(self):
            self.queries = []

        def query_range(self, query, start, end, step_seconds, max_points):
            self.queries.append(query)
            return []

    client = QueryClient()
    provider = HostPrometheusProvider(client)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=300)

    provider.cpu_mode_completeness_series(target(), {}, start, end, 300, 300, 10)

    assert client.queries == [
        "label_replace(count by (mode) (count by (cpu, mode) "
        '(rate(node_cpu_seconds_total{instance="192.0.2.10:9100",job="node-exporter",'
        'mode=~"idle|iowait|steal"}[300s]))), "check", "cpu_count", "mode", ".*") or '
        "label_replace(max by (mode) (count by (cpu, mode) "
        '(rate(node_cpu_seconds_total{instance="192.0.2.10:9100",job="node-exporter",'
        'mode=~"idle|iowait|steal"}[300s]))), "check", "max_per_cpu_series", "mode", ".*")'
    ]


def test_read_client_preserves_and_resets_prometheus_info_and_warning_annotations():
    session = FakeSession(
        [
            FakeResponse(
                {
                    "status": "success",
                    "data": {"result": []},
                    "infos": ["metric name does not use the recommended counter suffix"],
                    "warnings": ["partial response"],
                }
            ),
            FakeResponse({"status": "success", "data": {"result": []}}),
        ]
    )
    client = PrometheusReadClient("http://metrics.example", session=session)

    assert client.query("up") == []
    assert client.last_infos == ["metric name does not use the recommended counter suffix"]
    assert client.last_warnings == ["partial response"]

    assert client.query("up") == []
    assert client.last_infos == []
    assert client.last_warnings == []
