import json
import math
import re
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

import requests

from .identity import HOSTNAME_LABELS, HostIdentityError, parse_instance, resolve_host_identity
from .metrics import (
    CPU_PRESSURE_METRIC,
    MEMORY_PRESSURE_METRICS,
    PERF_COLLECTOR_SUCCESS_METRIC,
    PERF_COUNTER_METRICS,
    PERF_METRIC_UNITS,
    PERF_PER_CPU_METRICS,
    SCHEDSTAT_WAITING_METRIC,
    VMSTAT_METRIC_UNITS,
)
from .models import HostTarget


class PrometheusReadError(RuntimeError):
    pass


class HostTargetNotFound(PrometheusReadError):
    pass


class AmbiguousHostTarget(PrometheusReadError):
    pass


class HostInventoryLimitExceeded(PrometheusReadError):
    pass


MAX_HOST_TARGETS = 256


def parse_match_label(value: str) -> Tuple[str, str]:
    name, separator, label_value = value.partition("=")
    if not separator or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", name) or not label_value:
        raise ValueError("match labels must use the form name=value")
    if name in ("__name__", "cpu", "mode"):
        raise ValueError("match labels cannot select metric-name or CPU series dimensions")
    return name, label_value


def _escape_regex(value: str) -> str:
    return re.sub(r"([\\.^$|?*+(){}\[\]])", r"\\\1", value)


def _format_matchers(labels: Mapping[str, str], regex_label: Optional[Tuple[str, str]] = None) -> str:
    matchers = ["{}={}".format(name, json.dumps(value)) for name, value in sorted(labels.items())]
    if regex_label is not None:
        name, value = regex_label
        matchers.append("{}=~{}".format(name, json.dumps(value)))
    return "{" + ",".join(matchers) + "}"


def _append_matcher(selector: str, matcher: str) -> str:
    return selector[:-1] + "," + matcher + "}"


def _named_rate_query(metric_names: Sequence[str], selector: str, rate_window_seconds: int) -> str:
    return " or ".join(
        'label_replace(rate({}{}[{}s]), "source_metric", {}, "__name__", ".*")'.format(
            metric_name,
            selector,
            rate_window_seconds,
            json.dumps(metric_name),
        )
        for metric_name in metric_names
    )


def build_host_discovery_query(host: str, match_labels: Mapping[str, str]) -> str:
    raw_host = host.strip()
    parsed = parse_instance(host)
    branches = []

    for label in HOSTNAME_LABELS:
        exact_values = [parsed.value]
        if raw_host != parsed.value:
            exact_values.append(raw_host)
        for value in exact_values:
            labels = dict(match_labels)
            if label in labels and labels[label] != value:
                continue
            labels[label] = value
            branches.append("node_uname_info{}".format(_format_matchers(labels)))

        if parsed.kind == "hostname":
            patterns = ["^{}\\s*\\([^()]+\\)$".format(_escape_regex(parsed.value))]
        else:
            ip = _escape_regex(parsed.value)
            patterns = [
                "^{}\\s*\\([^()]+\\)$".format(ip),
                "^[^()]+\\s*\\({}\\)$".format(ip),
            ]
        for pattern in patterns:
            labels = dict(match_labels)
            if label in labels:
                continue
            branches.append("node_uname_info{}".format(_format_matchers(labels, (label, pattern))))

    if "instance" not in match_labels or match_labels["instance"] == host:
        labels = dict(match_labels)
        labels["instance"] = raw_host
        branches.append("node_uname_info{}".format(_format_matchers(labels)))

    instance_host = parsed.value
    if parsed.kind == "ip" and ":" in instance_host:
        instance_host = "[{}]".format(instance_host)
    instance_pattern: Optional[str] = "^{}\\s*(?:\\([^()]+\\))?(:[0-9]+)?$".format(_escape_regex(instance_host))
    reverse_pattern = None
    if parsed.kind == "hostname":
        reverse_pattern = "^[^()]+\\s*\\({}\\)(:[0-9]+)?$".format(_escape_regex(parsed.value))
    labels = dict(match_labels)
    if "instance" in labels:
        if labels["instance"] == raw_host:
            del labels["instance"]
        else:
            instance_pattern = None
    if instance_pattern is not None:
        branches.append("node_uname_info{}".format(_format_matchers(labels, ("instance", instance_pattern))))
    if reverse_pattern is not None and "instance" not in match_labels:
        branches.append("node_uname_info{}".format(_format_matchers(match_labels, ("instance", reverse_pattern))))

    if not branches:
        raise ValueError("host and match labels produce no valid target selector")
    return " or ".join(branches)


def build_host_inventory_query(match_labels: Mapping[str, str], max_targets: int) -> str:
    if max_targets <= 0:
        raise ValueError("max_targets must be positive")
    if max_targets > MAX_HOST_TARGETS:
        raise ValueError("max_targets must not exceed {}".format(MAX_HOST_TARGETS))
    selector = _format_matchers(match_labels) if match_labels else ""
    return "topk({}, node_uname_info{})".format(max_targets + 1, selector)


def build_target_selector(target: HostTarget, match_labels: Mapping[str, str]) -> str:
    labels: Dict[str, str] = {}
    for name in ("job", "instance"):
        value = target.labels.get(name)
        if value:
            labels[name] = value
    if "instance" not in labels:
        raise HostIdentityError("the selected target has no instance label", "identity_missing")

    for name, value in match_labels.items():
        if name in labels and labels[name] != value:
            raise AmbiguousHostTarget("match label {!r} conflicts with the selected target".format(name))
        labels[name] = value
    return _format_matchers(labels)


class PrometheusReadClient:
    """Small read-only client for the Prometheus-compatible HTTP query API."""

    def __init__(
        self,
        url: str,
        headers: Optional[Mapping[str, str]] = None,
        verify_tls: bool = True,
        timeout_seconds: int = 20,
        max_response_bytes: int = 16 * 1024 * 1024,
        session: Optional[requests.Session] = None,
    ) -> None:
        parsed_url = urlparse(url)
        if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
            raise ValueError("Prometheus URL must be an absolute HTTP or HTTPS URL")
        if parsed_url.query or parsed_url.fragment:
            raise ValueError("Prometheus URL must not include a query string or fragment")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive")

        self.base_url = url.rstrip("/")
        self.verify_tls = verify_tls
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self.session = session or requests.Session()
        self.last_warnings: List[str] = []
        self.last_infos: List[str] = []
        if headers:
            self.session.headers.update(headers)

    def _request(self, endpoint: str, params: Mapping[str, Any]) -> List[Dict[str, Any]]:
        url = "{}/api/v1/{}".format(self.base_url, endpoint)
        self.last_warnings = []
        self.last_infos = []
        response = None
        try:
            response = self.session.get(
                url,
                params=dict(params),
                timeout=self.timeout_seconds,
                verify=self.verify_tls,
                stream=True,
            )
            response.raise_for_status()
            content_length = getattr(response, "headers", {}).get("Content-Length")
            if content_length:
                try:
                    declared_bytes = int(content_length)
                except ValueError:
                    declared_bytes = 0
                if declared_bytes > self.max_response_bytes:
                    raise PrometheusReadError("Prometheus response exceeds the configured byte limit")

            content = bytearray()
            for chunk in response.iter_content(chunk_size=64 * 1024):
                if not chunk:
                    continue
                if len(content) + len(chunk) > self.max_response_bytes:
                    raise PrometheusReadError("Prometheus response exceeds the configured byte limit")
                content.extend(chunk)
            body = json.loads(content)
        except requests.RequestException as error:
            raise PrometheusReadError("Prometheus request failed: {}".format(error)) from error
        except (TypeError, ValueError) as error:
            raise PrometheusReadError("Prometheus returned invalid JSON") from error
        finally:
            if response is not None:
                response.close()

        if isinstance(body, dict):
            warnings = body.get("warnings", [])
            infos = body.get("infos", [])
            self.last_warnings = [str(item) for item in warnings] if isinstance(warnings, list) else []
            self.last_infos = [str(item) for item in infos] if isinstance(infos, list) else []

        if not isinstance(body, dict) or body.get("status") != "success":
            message = body.get("error", "unknown API error") if isinstance(body, dict) else "invalid response"
            raise PrometheusReadError("Prometheus query failed: {}".format(message))
        try:
            result = body["data"]["result"]
        except (KeyError, TypeError) as error:
            raise PrometheusReadError("Prometheus response has no result vector") from error
        if not isinstance(result, list):
            raise PrometheusReadError("Prometheus result is not a vector or matrix")
        return result

    def query(self, query: str) -> List[Dict[str, Any]]:
        return self._request("query", {"query": query})

    def query_range(
        self,
        query: str,
        start: datetime,
        end: datetime,
        step_seconds: int,
        max_points: int = 10000,
    ) -> List[Dict[str, Any]]:
        if step_seconds <= 0 or max_points <= 0:
            raise ValueError("step_seconds and max_points must be positive")
        duration = (end - start).total_seconds()
        if duration <= 0:
            raise ValueError("query range end must be after start")
        point_count = int(math.floor(duration / step_seconds)) + 1
        if point_count > max_points:
            raise ValueError(
                "query would return {} points, above the configured limit of {}".format(point_count, max_points)
            )
        params = {
            "query": query,
            "start": start.timestamp(),
            "end": end.timestamp(),
            "step": "{}s".format(step_seconds),
        }
        return self._request("query_range", params)


class HostPrometheusProvider:
    def __init__(self, client: PrometheusReadClient) -> None:
        self.client = client

    def inventory_target_labels(self, match_labels: Mapping[str, str], max_targets: int) -> List[Dict[str, str]]:
        results = self.client.query(build_host_inventory_query(match_labels, max_targets))
        if len(results) > max_targets:
            raise HostInventoryLimitExceeded(
                "Prometheus inventory exceeds --max-targets={} series; use --match-label to narrow it or raise "
                "--max-targets (maximum {})".format(max_targets, MAX_HOST_TARGETS)
            )

        labels_list = []
        for result in results:
            labels = result.get("metric", {})
            if not isinstance(labels, dict):
                raise PrometheusReadError("node_uname_info result has invalid labels")
            labels_list.append({str(name): str(value) for name, value in labels.items()})
        return labels_list

    def resolve_target(self, host: str, match_labels: Mapping[str, str]) -> HostTarget:
        results = self.client.query(build_host_discovery_query(host, match_labels))
        if not results:
            raise HostTargetNotFound("no node-exporter target matched the requested host")
        if len(results) != 1:
            raise AmbiguousHostTarget("multiple Prometheus targets matched; add --match-label name=value to select one")

        labels = results[0].get("metric", {})
        if not isinstance(labels, dict):
            raise PrometheusReadError("node_uname_info result has invalid labels")
        string_labels = {str(name): str(value) for name, value in labels.items()}
        identity = resolve_host_identity(string_labels)
        target = HostTarget(identity=identity, labels=string_labels)

        up_results = self.client.query("up{}".format(build_target_selector(target, match_labels)))
        if not up_results:
            raise HostTargetNotFound("selected target is stale or has no up metric")
        if len(up_results) != 1:
            raise AmbiguousHostTarget("selected target has multiple up series; add a target label selector")
        value = up_results[0].get("value")
        if not isinstance(value, (list, tuple)) or len(value) != 2:
            raise PrometheusReadError("selected target has an invalid up metric value")
        try:
            is_up = float(value[1])
        except (TypeError, ValueError) as error:
            raise PrometheusReadError("selected target has an invalid up metric value") from error
        if is_up != 1:
            raise HostTargetNotFound("selected node-exporter target is down (up=0)")
        return target

    def cpu_topology_series(
        self,
        target: HostTarget,
        match_labels: Mapping[str, str],
        start: datetime,
        end: datetime,
        step_seconds: int,
        max_points: int,
    ) -> List[Dict[str, Any]]:
        selector = build_target_selector(target, match_labels)
        selector = _append_matcher(selector, 'mode="idle"')
        query = "count(count by (cpu) (node_cpu_seconds_total{}))".format(selector)
        return self.client.query_range(query, start, end, step_seconds, max_points)

    def cpu_rate_series(
        self,
        target: HostTarget,
        match_labels: Mapping[str, str],
        start: datetime,
        end: datetime,
        step_seconds: int,
        rate_window_seconds: int,
        max_points: int,
    ) -> List[Dict[str, Any]]:
        selector = build_target_selector(target, match_labels)
        selector = _append_matcher(selector, 'mode=~"idle|iowait|steal"')
        query = "sum by (mode) (rate(node_cpu_seconds_total{}[{}s]))".format(selector, rate_window_seconds)
        return self.client.query_range(query, start, end, step_seconds, max_points)

    def cpu_mode_completeness_series(
        self,
        target: HostTarget,
        match_labels: Mapping[str, str],
        start: datetime,
        end: datetime,
        step_seconds: int,
        rate_window_seconds: int,
        max_points: int,
    ) -> List[Dict[str, Any]]:
        selector = build_target_selector(target, match_labels)
        selector = _append_matcher(selector, 'mode=~"idle|iowait|steal"')
        per_cpu_series = "count by (cpu, mode) (rate(node_cpu_seconds_total{}[{}s]))".format(
            selector, rate_window_seconds
        )
        query = (
            'label_replace(count by (mode) ({}), "check", "cpu_count", "mode", ".*") '
            'or label_replace(max by (mode) ({}), "check", "max_per_cpu_series", "mode", ".*")'
        ).format(per_cpu_series, per_cpu_series)
        return self.client.query_range(query, start, end, step_seconds, max_points)

    def memory_series(
        self,
        target: HostTarget,
        match_labels: Mapping[str, str],
        start: datetime,
        end: datetime,
        step_seconds: int,
        max_points: int,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        selector = build_target_selector(target, match_labels)
        total = self.client.query_range(
            "node_memory_MemTotal_bytes{}".format(selector), start, end, step_seconds, max_points
        )
        available = self.client.query_range(
            "node_memory_MemAvailable_bytes{}".format(selector), start, end, step_seconds, max_points
        )
        return total, available

    def scheduler_waiting_series(
        self,
        target: HostTarget,
        match_labels: Mapping[str, str],
        start: datetime,
        end: datetime,
        step_seconds: int,
        rate_window_seconds: int,
        max_points: int,
    ) -> List[Dict[str, Any]]:
        selector = build_target_selector(target, match_labels)
        query = "sum(rate({}{}[{}s]))".format(SCHEDSTAT_WAITING_METRIC, selector, rate_window_seconds)
        return self.client.query_range(query, start, end, step_seconds, max_points)

    def scheduler_waiting_completeness_series(
        self,
        target: HostTarget,
        match_labels: Mapping[str, str],
        start: datetime,
        end: datetime,
        step_seconds: int,
        rate_window_seconds: int,
        max_points: int,
    ) -> List[Dict[str, Any]]:
        selector = build_target_selector(target, match_labels)
        per_cpu_series = "count by (cpu) (rate({}{}[{}s]))".format(
            SCHEDSTAT_WAITING_METRIC, selector, rate_window_seconds
        )
        query = (
            'count by (check) (label_replace({}, "check", "cpu_count", "cpu", ".*")) '
            'or max by (check) (label_replace({}, "check", "max_per_cpu_series", "cpu", ".*"))'
        ).format(per_cpu_series, per_cpu_series)
        return self.client.query_range(query, start, end, step_seconds, max_points)

    def pressure_series(
        self,
        target: HostTarget,
        match_labels: Mapping[str, str],
        start: datetime,
        end: datetime,
        step_seconds: int,
        rate_window_seconds: int,
        max_points: int,
        metric_names: Optional[Sequence[str]] = None,
    ) -> List[Dict[str, Any]]:
        selector = build_target_selector(target, match_labels)
        allowed_metrics = (CPU_PRESSURE_METRIC,) + MEMORY_PRESSURE_METRICS
        selected_metrics = tuple(metric_names) if metric_names is not None else allowed_metrics
        if (
            not selected_metrics
            or len(set(selected_metrics)) != len(selected_metrics)
            or any(name not in allowed_metrics for name in selected_metrics)
        ):
            raise ValueError("pressure metric names must be a unique nonempty subset of the fixed allow-list")
        query = _named_rate_query(selected_metrics, selector, rate_window_seconds)
        return self.client.query_range(query, start, end, step_seconds, max_points)

    def vmstat_series(
        self,
        target: HostTarget,
        match_labels: Mapping[str, str],
        start: datetime,
        end: datetime,
        step_seconds: int,
        rate_window_seconds: int,
        max_points: int,
    ) -> List[Dict[str, Any]]:
        selector = build_target_selector(target, match_labels)
        query = _named_rate_query(tuple(VMSTAT_METRIC_UNITS), selector, rate_window_seconds)
        return self.client.query_range(query, start, end, step_seconds, max_points)

    def perf_counter_series(
        self,
        target: HostTarget,
        match_labels: Mapping[str, str],
        start: datetime,
        end: datetime,
        step_seconds: int,
        rate_window_seconds: int,
        max_points: int,
        metric_names: Sequence[str],
        cpu_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        selector = build_target_selector(target, match_labels)
        allowed_metrics = tuple(PERF_METRIC_UNITS)
        selected_metrics = tuple(metric_names)
        if (
            not selected_metrics
            or len(set(selected_metrics)) != len(selected_metrics)
            or any(name not in allowed_metrics for name in selected_metrics)
        ):
            raise ValueError("perf metric names must be a unique nonempty subset of the fixed allow-list")
        if rate_window_seconds <= 0:
            raise ValueError("rate_window_seconds must be positive")
        if cpu_filter is not None and not re.fullmatch(r"[0-9]+", cpu_filter):
            raise ValueError("CPU filter must be a nonnegative logical CPU number")
        queries = []
        for metric_name in selected_metrics:
            metric_selector = selector
            if cpu_filter is not None and metric_name in PERF_PER_CPU_METRICS:
                metric_selector = _append_matcher(
                    metric_selector,
                    "cpu={}".format(json.dumps(cpu_filter)),
                )
            queries.append(_named_rate_query((metric_name,), metric_selector, rate_window_seconds))
        query = " or ".join(queries)
        return self.client.query_range(query, start, end, step_seconds, max_points)

    def perf_collector_inventory_series(
        self,
        target: HostTarget,
        match_labels: Mapping[str, str],
    ) -> List[Dict[str, Any]]:
        selector = build_target_selector(target, match_labels)
        success_selector = _append_matcher(selector, 'collector="perf"')
        queries = [
            'label_replace({}{}, "source_metric", "{}", "__name__", ".*")'.format(
                PERF_COLLECTOR_SUCCESS_METRIC,
                success_selector,
                PERF_COLLECTOR_SUCCESS_METRIC,
            )
        ]
        for metric_name in PERF_COUNTER_METRICS:
            queries.append(
                'label_replace({}{}, "source_metric", "{}", "__name__", ".*")'.format(
                    metric_name,
                    selector,
                    metric_name,
                )
            )
        return self.client.query(" or ".join(queries))
