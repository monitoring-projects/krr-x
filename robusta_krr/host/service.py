from datetime import datetime
from typing import Dict, List, Mapping, Optional, Set

from .analysis import analyze_cpu, analyze_memory, expected_sample_count
from .identity import HostIdentityError, resolve_host_identity
from .models import (
    HostRecommendationBatch,
    HostRecommendationReport,
    HostRecommendationResult,
    HostResultStatus,
    HostTarget,
)
from .prometheus import AmbiguousHostTarget, HostPrometheusProvider, HostTargetNotFound, PrometheusReadError


def analyze_host(
    provider: HostPrometheusProvider,
    host: str,
    match_labels: Mapping[str, str],
    start: datetime,
    end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float = 95,
    cpu_target_utilization: Optional[float] = None,
    memory_target_utilization: Optional[float] = None,
    minimum_samples: int = 100,
    minimum_coverage: float = 0.8,
    max_points: int = 10000,
) -> HostRecommendationReport:
    if rate_window_seconds <= 0:
        raise ValueError("rate_window_seconds must be positive")
    expected_samples = expected_sample_count(start.timestamp(), end.timestamp(), step_seconds)
    if expected_samples > max_points:
        raise ValueError(
            "query would return {} points, above the configured limit of {}".format(expected_samples, max_points)
        )

    target = provider.resolve_target(host, match_labels)
    cpu_topology_series = provider.cpu_topology_series(
        target,
        match_labels,
        start,
        end,
        step_seconds,
        max_points,
    )
    cpu_mode_completeness_series = provider.cpu_mode_completeness_series(
        target,
        match_labels,
        start,
        end,
        step_seconds,
        rate_window_seconds,
        max_points,
    )
    cpu_series = provider.cpu_rate_series(
        target,
        match_labels,
        start,
        end,
        step_seconds,
        rate_window_seconds,
        max_points,
    )
    total_series, available_series = provider.memory_series(
        target,
        match_labels,
        start,
        end,
        step_seconds,
        max_points,
    )

    cpu = analyze_cpu(
        cpu_series,
        cpu_topology_series,
        expected_samples,
        cpu_target_utilization,
        percentile_value,
        minimum_samples,
        minimum_coverage,
        mode_completeness_series=cpu_mode_completeness_series,
    )
    memory = analyze_memory(
        total_series,
        available_series,
        expected_samples,
        memory_target_utilization,
        percentile_value,
        minimum_samples,
        minimum_coverage,
    )
    return HostRecommendationReport(
        identity=target.identity,
        window_start=start,
        window_end=end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        percentile=percentile_value,
        cpu=cpu,
        memory=memory,
    )


def _inventory_display_name(labels: Mapping[str, str], index: int) -> str:
    for label in ("node", "nodename", "hostname", "instance"):
        value = labels.get(label, "").strip()
        if value:
            return value
    return "unidentified-{}".format(index)


def _batch_error_status(error: Exception) -> HostResultStatus:
    if isinstance(error, HostIdentityError):
        if error.status == "identity_conflict":
            return "identity_conflict"
        if error.status == "identity_missing":
            return "identity_missing"
        return "error"
    if isinstance(error, AmbiguousHostTarget):
        return "ambiguous_target"
    if isinstance(error, HostTargetNotFound):
        return "target_not_found"
    if isinstance(error, PrometheusReadError):
        return "query_error"
    return "error"


def analyze_hosts(
    provider: HostPrometheusProvider,
    match_labels: Mapping[str, str],
    start: datetime,
    end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float = 95,
    cpu_target_utilization: Optional[float] = None,
    memory_target_utilization: Optional[float] = None,
    minimum_samples: int = 100,
    minimum_coverage: float = 0.8,
    max_points: int = 10000,
    max_targets: int = 64,
) -> HostRecommendationBatch:
    """Analyze a bounded Prometheus inventory sequentially, retaining per-host failures."""
    inventory = provider.inventory_target_labels(match_labels, max_targets)
    if not inventory:
        raise HostTargetNotFound("no node-exporter targets found in node_uname_info")

    targets_by_name: Dict[str, List[HostTarget]] = {}
    results: List[HostRecommendationResult] = []
    for index, labels in enumerate(inventory, 1):
        try:
            identity = resolve_host_identity(labels)
        except HostIdentityError as error:
            results.append(
                HostRecommendationResult(
                    host=_inventory_display_name(labels, index),
                    status=_batch_error_status(error),
                    raw_labels=[labels],
                    error=str(error),
                )
            )
            continue

        target = HostTarget(identity=identity, labels=labels)
        targets_by_name.setdefault(identity.name, []).append(target)

    address_owners: Dict[str, Set[str]] = {}
    for host, targets in targets_by_name.items():
        for target in targets:
            addresses = set(target.identity.aliases)
            if target.identity.kind == "ip":
                addresses.add(target.identity.name)
            for address in addresses:
                address_owners.setdefault(address, set()).add(host)

    address_conflicts = {}
    for address, hosts in address_owners.items():
        if len(hosts) > 1:
            for host in hosts:
                address_conflicts[host] = sorted(hosts)

    for host, targets in sorted(targets_by_name.items()):
        if host in address_conflicts:
            conflicting_hosts = ", ".join(address_conflicts[host])
            results.append(
                HostRecommendationResult(
                    host=host,
                    status="ambiguous_target",
                    identity=targets[0].identity,
                    raw_labels=[target.labels for target in targets],
                    error="an IP identity is shared with multiple hosts: {}".format(conflicting_hosts),
                )
            )
            continue

        if len(targets) > 1:
            results.append(
                HostRecommendationResult(
                    host=host,
                    status="ambiguous_target",
                    identity=targets[0].identity,
                    raw_labels=[target.labels for target in targets],
                    error="multiple node_uname_info target series resolve to this host; add --match-label to disambiguate",
                )
            )
            continue

        try:
            report = analyze_host(
                provider=provider,
                host=host,
                match_labels=match_labels,
                start=start,
                end=end,
                step_seconds=step_seconds,
                rate_window_seconds=rate_window_seconds,
                percentile_value=percentile_value,
                cpu_target_utilization=cpu_target_utilization,
                memory_target_utilization=memory_target_utilization,
                minimum_samples=minimum_samples,
                minimum_coverage=minimum_coverage,
                max_points=max_points,
            )
        except (HostIdentityError, PrometheusReadError, ValueError) as error:
            results.append(
                HostRecommendationResult(
                    host=host,
                    status=_batch_error_status(error),
                    identity=targets[0].identity,
                    raw_labels=[targets[0].labels],
                    error=str(error),
                )
            )
        else:
            results.append(
                HostRecommendationResult(
                    host=host,
                    status="ok",
                    identity=report.identity,
                    report=report,
                )
            )

    results.sort(key=lambda result: (result.host.casefold(), result.status))
    return HostRecommendationBatch(
        inventory_series_count=len(inventory),
        result_count=len(results),
        results=results,
    )
