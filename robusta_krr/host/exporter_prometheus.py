import ipaddress
import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from .exporter_metrics import (
    EBPF_ACCEPT_HISTOGRAM,
    EBPF_HISTOGRAM_SCENARIOS,
    EBPF_LLC_SIGNALS,
    EBPF_SYN_BACKLOG_HISTOGRAM,
    PCP_IO_SIGNALS,
)
from .identity import HostIdentityError, parse_instance, resolve_host_identity
from .models import HostIdentity
from .prometheus import (
    MAX_HOST_TARGETS,
    AmbiguousHostTarget,
    HostInventoryLimitExceeded,
    HostTargetNotFound,
    PrometheusReadClient,
    _format_matchers,
)


@dataclass
class ExporterTarget:
    instance: str
    job: Optional[str]
    labels: Dict[str, str]
    up: bool
    identity: Optional[HostIdentity]
    identity_status: str
    error: Optional[str] = None

    @property
    def key(self) -> Tuple[str, str]:
        return (self.job or "", self.instance)


def _target_selector(target_port: int, match_labels: Mapping[str, str]) -> str:
    if not 1 <= target_port <= 65535:
        raise ValueError("target port must be between 1 and 65535")
    return _format_matchers(match_labels, ("instance", r".*:{}".format(target_port)))


def build_target_health_query(target_port: int, match_labels: Mapping[str, str], max_targets: int) -> str:
    if max_targets < 1 or max_targets > MAX_HOST_TARGETS:
        raise ValueError("max_targets must be between 1 and {}".format(MAX_HOST_TARGETS))
    selector = _target_selector(target_port, match_labels)
    return "topk({}, up{})".format(max_targets + 1, selector)


def build_family_inventory_query(metric_names: Sequence[str], target_port: int, match_labels: Mapping[str, str]) -> str:
    if not metric_names or len(set(metric_names)) != len(metric_names):
        raise ValueError("metric family inventory requires a unique fixed allow-list")
    selector = _target_selector(target_port, match_labels)
    branches = [
        'label_replace({}{}, "source_metric", {}, "__name__", ".*")'.format(
            metric_name, selector, json.dumps(metric_name)
        )
        for metric_name in metric_names
    ]
    return "count by (source_metric, instance, job) ({})".format(" or ".join(branches))


def build_pcp_identity_query(target_port: int, match_labels: Mapping[str, str]) -> str:
    selector = _target_selector(target_port, match_labels)
    return "kernel_all_load{}".format(selector)


def build_pod_identity_query(namespace: str, max_records: int) -> str:
    if not namespace or not namespace.strip():
        raise ValueError("an exporter namespace is required for eBPF host identity mapping")
    if max_records < 1:
        raise ValueError("max_records must be positive")
    selector = _format_matchers({"namespace": namespace})
    return "topk({}, kube_pod_info{})".format(max_records + 1, selector)


def _label_replace(expression: str, source_metric: str) -> str:
    return 'label_replace({}, "source_metric", {}, "__name__", ".*")'.format(expression, json.dumps(source_metric))


def build_pcp_io_pressure_query(target_port: int, match_labels: Mapping[str, str], rate_window_seconds: int) -> str:
    if rate_window_seconds <= 0:
        raise ValueError("rate_window_seconds must be positive")
    selector = _target_selector(target_port, match_labels)
    branches = []
    for alias, definition in PCP_IO_SIGNALS.items():
        metric_selector = selector
        if alias == "io_psi_some_10s":
            metric_selector = metric_selector[:-1] + ',instname="10 second"}'
        elif alias == "io_psi_some_5m":
            metric_selector = metric_selector[:-1] + ',instname="5 minute"}'

        raw = "{}{}".format(definition.metric_name, metric_selector)
        if definition.operation == "counter_rate":
            expression = "rate({}[{}s])".format(raw, rate_window_seconds)
        else:
            expression = raw
        branches.append(_label_replace(expression, alias))
    return " or ".join(branches)


def _histogram_query_parts(
    family: str,
    dimensions: Sequence[str],
    selector: str,
    rate_window_seconds: int,
    quantile: float,
    quantile_signal: str,
    event_rate_signal: str,
) -> List[str]:
    if not 0 < quantile < 1:
        raise ValueError("quantile must be greater than zero and less than one")
    if rate_window_seconds <= 0:
        raise ValueError("rate_window_seconds must be positive")

    bucket_metric = "{}_bucket{}".format(family, selector)
    count_metric = "{}_count{}".format(family, selector)
    # Keep each target and observation label-set independent; no fleet-level aggregation is implied.
    quantile_expression = "histogram_quantile({}, rate({}[{}s]))".format(quantile, bucket_metric, rate_window_seconds)
    event_rate_expression = "rate({}[{}s])".format(count_metric, rate_window_seconds)
    return [
        _label_replace(quantile_expression, quantile_signal),
        _label_replace(event_rate_expression, event_rate_signal),
    ]


def build_ebpf_histogram_query(
    scenario: str,
    target_port: int,
    match_labels: Mapping[str, str],
    rate_window_seconds: int,
    quantile: float,
) -> str:
    selector = _target_selector(target_port, match_labels)
    if scenario == "tcp-listener-pressure":
        definitions = (EBPF_ACCEPT_HISTOGRAM, EBPF_SYN_BACKLOG_HISTOGRAM)
    else:
        try:
            definitions = (EBPF_HISTOGRAM_SCENARIOS[scenario],)
        except KeyError as error:
            raise ValueError("unsupported eBPF histogram scenario: {}".format(scenario)) from error

    branches = []
    for definition in definitions:
        branches.extend(
            _histogram_query_parts(
                family=definition.source_family,
                dimensions=definition.dimensions,
                selector=selector,
                rate_window_seconds=rate_window_seconds,
                quantile=quantile,
                quantile_signal=definition.quantile_signal,
                event_rate_signal=definition.event_rate_signal,
            )
        )
    return " or ".join(branches)


def build_ebpf_llc_rate_query(target_port: int, match_labels: Mapping[str, str], rate_window_seconds: int) -> str:
    if rate_window_seconds <= 0:
        raise ValueError("rate_window_seconds must be positive")
    selector = _target_selector(target_port, match_labels)
    return " or ".join(
        _label_replace(
            "rate({}{}[{}s])".format(definition.metric_name, selector, rate_window_seconds),
            alias,
        )
        for alias, definition in EBPF_LLC_SIGNALS.items()
    )


def _string_labels(series: Mapping[str, Any]) -> Dict[str, str]:
    labels = series.get("metric", {})
    if not isinstance(labels, dict):
        return {}
    return {str(name): str(value) for name, value in labels.items()}


def _instant_value(series: Mapping[str, Any]) -> Optional[float]:
    value = series.get("value")
    if not isinstance(value, (list, tuple)) or len(value) != 2:
        return None
    try:
        number = float(value[1])
    except (TypeError, ValueError):
        return None
    return number


def _canonical_ip(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


class HostExporterPrometheusProvider:
    """Bounded read-only Prometheus access for PCP and eBPF host scenarios."""

    def __init__(self, client: PrometheusReadClient):
        self.client = client
        self._prometheus_infos: List[str] = []
        self._prometheus_warnings: List[str] = []
        self.last_inventory_series_count = 0

    @property
    def prometheus_infos(self) -> List[str]:
        return list(dict.fromkeys(self._prometheus_infos))

    @property
    def prometheus_warnings(self) -> List[str]:
        return list(dict.fromkeys(self._prometheus_warnings))

    def _query(self, expression: str) -> List[Dict[str, Any]]:
        result = self.client.query(expression)
        self._capture_infos()
        return result

    def _query_range(
        self,
        expression: str,
        start: datetime,
        end: datetime,
        step_seconds: int,
        max_points: int,
    ) -> List[Dict[str, Any]]:
        result = self.client.query_range(expression, start, end, step_seconds, max_points)
        self._capture_infos()
        return result

    def _capture_infos(self) -> None:
        for message in getattr(self.client, "last_infos", []):
            if message not in self._prometheus_infos:
                self._prometheus_infos.append(message)
        for message in getattr(self.client, "last_warnings", []):
            if message not in self._prometheus_warnings:
                self._prometheus_warnings.append(message)

    def query_family_inventory(
        self,
        metric_names: Sequence[str],
        target_port: int,
        match_labels: Mapping[str, str],
    ) -> List[Dict[str, Any]]:
        expression = build_family_inventory_query(metric_names, target_port, match_labels)
        return self._query(expression)

    def query_configured_profiles(self, target_port: int, match_labels: Mapping[str, str]) -> List[Dict[str, Any]]:
        return self._query("ebpf_exporter_enabled_configs{}".format(_target_selector(target_port, match_labels)))

    def query_range(
        self,
        expression: str,
        start: datetime,
        end: datetime,
        step_seconds: int,
        max_points: int,
    ) -> List[Dict[str, Any]]:
        return self._query_range(expression, start, end, step_seconds, max_points)

    def inventory_targets(
        self,
        exporter: str,
        target_port: int,
        match_labels: Mapping[str, str],
        max_targets: int,
        namespace: Optional[str] = None,
    ) -> List[ExporterTarget]:
        up_rows = self._query(build_target_health_query(target_port, match_labels, max_targets))
        self.last_inventory_series_count = len(up_rows)
        if len(up_rows) > max_targets:
            raise HostInventoryLimitExceeded(
                "exporter target inventory exceeds the configured limit of {}".format(max_targets)
            )

        targets_by_key: Dict[Tuple[str, str], ExporterTarget] = {}
        for row in up_rows:
            labels = _string_labels(row)
            instance = labels.get("instance")
            if not instance:
                continue
            job = labels.get("job")
            value = _instant_value(row)
            target = ExporterTarget(
                instance=instance,
                job=job,
                labels=labels,
                up=value is not None and value > 0,
                identity=None,
                identity_status="unmapped",
            )
            if target.key in targets_by_key:
                existing = targets_by_key[target.key]
                existing.identity_status = "ambiguous"
                existing.error = "duplicate exporter target series have the same job and instance"
            else:
                targets_by_key[target.key] = target

        targets = list(targets_by_key.values())
        if exporter == "pcp":
            self._map_pcp_identity(targets, target_port, match_labels)
        elif exporter == "ebpf":
            if not namespace:
                raise ValueError("the --namespace option is required for eBPF host mapping")
            self._map_ebpf_identity(targets, namespace, max_targets)
        else:
            raise ValueError("exporter must be pcp or ebpf")

        self._mark_duplicate_identities(targets)
        return sorted(
            targets,
            key=lambda item: (
                (item.identity.name if item.identity is not None else item.instance).casefold(),
                item.identity_status,
                item.instance,
            ),
        )

    def _map_pcp_identity(
        self,
        targets: Sequence[ExporterTarget],
        target_port: int,
        match_labels: Mapping[str, str],
    ) -> None:
        identity_rows = self._query(build_pcp_identity_query(target_port, match_labels))
        names_by_instance: Dict[str, Set[str]] = defaultdict(set)
        labels_by_instance: Dict[str, Dict[str, str]] = {}
        for row in identity_rows:
            labels = _string_labels(row)
            instance = labels.get("instance")
            hostname = labels.get("hostname")
            if instance and hostname:
                names_by_instance[instance].add(hostname)
                labels_by_instance[instance] = labels

        for target in targets:
            names = names_by_instance.get(target.instance, set())
            if len(names) > 1:
                target.identity_status = "ambiguous"
                target.error = "PCP identity metrics report multiple hostnames for one target"
                continue
            if len(names) == 1:
                labels = labels_by_instance[target.instance]
                try:
                    target.identity = resolve_host_identity(labels)
                except HostIdentityError as error:
                    target.identity_status = "ambiguous"
                    target.error = str(error)
                else:
                    target.identity_status = "resolved"
                continue
            try:
                target.identity = resolve_host_identity(target.labels)
            except HostIdentityError as error:
                target.identity_status = "unmapped"
                target.error = str(error)
            else:
                target.identity_status = "instance_fallback"

    def _map_ebpf_identity(self, targets: Sequence[ExporterTarget], namespace: str, max_targets: int) -> None:
        rows = self._query(build_pod_identity_query(namespace, max_targets))
        if len(rows) > max_targets:
            raise HostInventoryLimitExceeded(
                "pod identity inventory in the selected namespace exceeds the configured limit of {}".format(
                    max_targets
                )
            )

        pods_by_ip: Dict[str, List[Dict[str, str]]] = defaultdict(list)
        for row in rows:
            labels = _string_labels(row)
            pod_ip = _canonical_ip(labels.get("pod_ip", ""))
            if pod_ip:
                pods_by_ip[pod_ip].append(labels)

        for target in targets:
            try:
                parsed = parse_instance(target.instance)
            except ValueError as error:
                target.identity_status = "unmapped"
                target.error = "invalid eBPF target instance: {}".format(error)
                continue
            target_ip = _canonical_ip(parsed.value) if parsed.kind == "ip" else None
            matches = pods_by_ip.get(target_ip or "", [])
            if len(matches) != 1:
                target.identity_status = "ambiguous" if matches else "unmapped"
                target.error = (
                    "multiple kube_pod_info records map to the eBPF pod IP"
                    if matches
                    else "no unique kube_pod_info.pod_ip mapping exists for the eBPF target"
                )
                continue

            pod_labels = matches[0]
            node_name = pod_labels.get("node")
            if not node_name:
                target.identity_status = "unmapped"
                target.error = "the matching kube_pod_info record has no node label"
                continue
            target.identity = HostIdentity(
                name=node_name,
                kind="hostname",
                source_label="kube_pod_info.node",
                aliases=[target_ip] if target_ip else [],
                raw_labels=pod_labels,
            )
            target.identity_status = "resolved"

    @staticmethod
    def _mark_duplicate_identities(targets: Sequence[ExporterTarget]) -> None:
        owners: Dict[str, List[ExporterTarget]] = defaultdict(list)
        for target in targets:
            if target.identity is not None and target.identity_status in ("resolved", "instance_fallback"):
                addresses = set(target.identity.aliases)
                if target.identity.kind == "ip":
                    addresses.add(target.identity.name)
                for address in addresses:
                    owners[address.casefold()].append(target)
                owners["host:{}".format(target.identity.name.casefold())].append(target)
        for host, matches in owners.items():
            if len(matches) > 1:
                for target in matches:
                    target.identity_status = "ambiguous"
                    target.error = "multiple exporter targets resolve to host {}".format(host)

    @staticmethod
    def select_targets(targets: Sequence[ExporterTarget], host: Optional[str]) -> List[ExporterTarget]:
        if not host:
            return list(targets)
        wanted = host.strip().casefold()
        matches = []
        for target in targets:
            candidates = {target.instance.casefold()}
            if target.identity is not None:
                candidates.add(target.identity.name.casefold())
                candidates.update(alias.casefold() for alias in target.identity.aliases)
            if wanted in candidates:
                matches.append(target)
        if not matches:
            raise HostTargetNotFound("no exporter target matches host {!r}".format(host))
        if len(matches) > 1:
            raise AmbiguousHostTarget("host {!r} matches multiple exporter targets; add --match-label".format(host))
        return matches
