from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Mapping, Optional, Set, Tuple

from .analysis import expected_sample_count
from .identity import HostIdentityError, resolve_host_identity
from .metrics import PERF_HARDWARE_METRICS, PERF_SCENARIO_METRICS
from .models import (
    HostIdentity,
    HostPerfAnalysisScenario,
    HostPerfBatch,
    HostPerfCollectorStatusBatch,
    HostPerfCollectorStatusReport,
    HostPerfCollectorStatusResult,
    HostPerfReport,
    HostPerfResult,
    HostPerfTrendBatch,
    HostPerfTrendReport,
    HostPerfTrendResult,
    HostResultStatus,
    HostTarget,
)
from .perf import analyze_perf_collector_status, analyze_perf_counters, analyze_perf_hardware_trend
from .prometheus import HostPrometheusProvider, HostTargetNotFound, PrometheusReadError
from .service import _batch_error_status, _inventory_display_name


@dataclass
class _InventoryEntry:
    host: str
    status: HostResultStatus = "ok"
    identity: Optional[HostIdentity] = None
    target: Optional[HostTarget] = None
    raw_labels: List[Dict[str, str]] = field(default_factory=list)
    error: Optional[str] = None


def _validate_perf_window(
    start: datetime,
    end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    max_points: int,
) -> int:
    if end <= start:
        raise ValueError("analysis end must be after start")
    if step_seconds <= 0:
        raise ValueError("step_seconds must be positive")
    if rate_window_seconds <= 0:
        raise ValueError("rate_window_seconds must be positive")
    if max_points <= 0:
        raise ValueError("max_points must be positive")
    expected_samples = expected_sample_count(start.timestamp(), end.timestamp(), step_seconds)
    if expected_samples > max_points:
        raise ValueError(
            "query would return {} points, above the configured limit of {}".format(expected_samples, max_points)
        )
    return expected_samples


def _validate_perf_scenario(analysis_scenario: HostPerfAnalysisScenario) -> None:
    if analysis_scenario not in PERF_SCENARIO_METRICS:
        raise ValueError("analysis_scenario must be scheduler-pressure or page-fault-pressure")


def _validate_perf_quality_options(
    percentile_value: float,
    minimum_samples: int,
    minimum_coverage: float,
) -> None:
    if not 0 <= percentile_value <= 100:
        raise ValueError("percentile must be between 0 and 100")
    if minimum_samples < 1 or not 0 <= minimum_coverage <= 1:
        raise ValueError("sample requirements must be positive and coverage must be between zero and one")


def _validate_cpu_filter(cpu_filter: Optional[str]) -> None:
    if cpu_filter is not None and not cpu_filter.isdigit():
        raise ValueError("CPU filter must be a nonnegative logical CPU number")


def _inventory_targets(
    provider: HostPrometheusProvider,
    match_labels: Mapping[str, str],
    max_targets: int,
) -> Tuple[int, List[_InventoryEntry]]:
    inventory = provider.inventory_target_labels(match_labels, max_targets)
    if not inventory:
        raise HostTargetNotFound("no node-exporter targets found in node_uname_info")

    targets_by_name: Dict[str, List[HostTarget]] = {}
    entries = []
    for index, labels in enumerate(inventory, 1):
        try:
            identity = resolve_host_identity(labels)
        except HostIdentityError as error:
            entries.append(
                _InventoryEntry(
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
        raw_labels = [target.labels for target in targets]
        if host in address_conflicts:
            conflicting_hosts = ", ".join(address_conflicts[host])
            entries.append(
                _InventoryEntry(
                    host=host,
                    status="ambiguous_target",
                    identity=targets[0].identity,
                    raw_labels=raw_labels,
                    error="an IP identity is shared with multiple hosts: {}".format(conflicting_hosts),
                )
            )
        elif len(targets) > 1:
            entries.append(
                _InventoryEntry(
                    host=host,
                    status="ambiguous_target",
                    identity=targets[0].identity,
                    raw_labels=raw_labels,
                    error="multiple node_uname_info target series resolve to this host; add --match-label to disambiguate",
                )
            )
        else:
            entries.append(
                _InventoryEntry(
                    host=host,
                    identity=targets[0].identity,
                    target=targets[0],
                    raw_labels=raw_labels,
                )
            )

    entries.sort(key=lambda entry: (entry.host.casefold(), entry.status))
    return len(inventory), entries


def analyze_host_perf(
    provider: HostPrometheusProvider,
    host: str,
    match_labels: Mapping[str, str],
    start: datetime,
    end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float = 95,
    minimum_samples: int = 100,
    minimum_coverage: float = 0.8,
    max_points: int = 10000,
    analysis_scenario: HostPerfAnalysisScenario = "scheduler",
    cpu_filter: Optional[str] = None,
) -> HostPerfReport:
    _validate_perf_scenario(analysis_scenario)
    _validate_cpu_filter(cpu_filter)
    _validate_perf_quality_options(percentile_value, minimum_samples, minimum_coverage)
    expected_samples = _validate_perf_window(start, end, step_seconds, rate_window_seconds, max_points)
    target = provider.resolve_target(host, match_labels)
    series = provider.perf_counter_series(
        target=target,
        match_labels=match_labels,
        start=start,
        end=end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        max_points=max_points,
        metric_names=PERF_SCENARIO_METRICS[analysis_scenario],
        cpu_filter=cpu_filter,
    )
    return analyze_perf_counters(
        identity=target.identity,
        series=series,
        window_start=start,
        window_end=end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        percentile_value=percentile_value,
        minimum_samples=minimum_samples,
        minimum_coverage=minimum_coverage,
        expected_samples=expected_samples,
        analysis_scenario=analysis_scenario,
        cpu_filter=cpu_filter,
    )


def analyze_hosts_perf(
    provider: HostPrometheusProvider,
    match_labels: Mapping[str, str],
    start: datetime,
    end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float = 95,
    minimum_samples: int = 100,
    minimum_coverage: float = 0.8,
    max_points: int = 10000,
    max_targets: int = 64,
    analysis_scenario: HostPerfAnalysisScenario = "scheduler",
    cpu_filter: Optional[str] = None,
) -> HostPerfBatch:
    _validate_perf_scenario(analysis_scenario)
    _validate_cpu_filter(cpu_filter)
    _validate_perf_quality_options(percentile_value, minimum_samples, minimum_coverage)
    _validate_perf_window(start, end, step_seconds, rate_window_seconds, max_points)
    inventory_count, entries = _inventory_targets(provider, match_labels, max_targets)
    results = []
    for entry in entries:
        if entry.target is None:
            results.append(
                HostPerfResult(
                    host=entry.host,
                    status=entry.status,
                    identity=entry.identity,
                    raw_labels=entry.raw_labels,
                    error=entry.error,
                )
            )
            continue
        try:
            report = analyze_host_perf(
                provider=provider,
                host=entry.host,
                match_labels=match_labels,
                start=start,
                end=end,
                step_seconds=step_seconds,
                rate_window_seconds=rate_window_seconds,
                percentile_value=percentile_value,
                minimum_samples=minimum_samples,
                minimum_coverage=minimum_coverage,
                max_points=max_points,
                analysis_scenario=analysis_scenario,
                cpu_filter=cpu_filter,
            )
        except (HostIdentityError, PrometheusReadError, ValueError) as error:
            results.append(
                HostPerfResult(
                    host=entry.host,
                    status=_batch_error_status(error),
                    identity=entry.identity,
                    raw_labels=entry.raw_labels,
                    error=str(error),
                )
            )
        else:
            results.append(
                HostPerfResult(
                    host=entry.host,
                    status="ok",
                    identity=report.identity,
                    report=report,
                )
            )

    results.sort(key=lambda result: (result.host.casefold(), result.status))
    return HostPerfBatch(
        analysis_scenario=analysis_scenario,
        inventory_series_count=inventory_count,
        result_count=len(results),
        window_start=start,
        window_end=end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        percentile=percentile_value,
        minimum_samples=minimum_samples,
        minimum_coverage=minimum_coverage,
        cpu_filter=cpu_filter,
        results=results,
    )


def analyze_host_perf_collector_status(
    provider: HostPrometheusProvider,
    host: str,
    match_labels: Mapping[str, str],
    checked_at: datetime,
) -> HostPerfCollectorStatusReport:
    target = provider.resolve_target(host, match_labels)
    series = provider.perf_collector_inventory_series(target, match_labels)
    return analyze_perf_collector_status(target.identity, series, checked_at)


def analyze_hosts_perf_collector_status(
    provider: HostPrometheusProvider,
    match_labels: Mapping[str, str],
    max_targets: int,
    checked_at: datetime,
) -> HostPerfCollectorStatusBatch:
    inventory_count, entries = _inventory_targets(provider, match_labels, max_targets)
    results = []
    for entry in entries:
        if entry.target is None:
            results.append(
                HostPerfCollectorStatusResult(
                    host=entry.host,
                    status=entry.status,
                    identity=entry.identity,
                    raw_labels=entry.raw_labels,
                    error=entry.error,
                )
            )
            continue
        try:
            report = analyze_host_perf_collector_status(
                provider=provider,
                host=entry.host,
                match_labels=match_labels,
                checked_at=checked_at,
            )
        except (HostIdentityError, PrometheusReadError, ValueError) as error:
            results.append(
                HostPerfCollectorStatusResult(
                    host=entry.host,
                    status=_batch_error_status(error),
                    identity=entry.identity,
                    raw_labels=entry.raw_labels,
                    error=str(error),
                )
            )
        else:
            results.append(
                HostPerfCollectorStatusResult(
                    host=entry.host,
                    status="ok",
                    identity=report.identity,
                    report=report,
                )
            )

    results.sort(key=lambda result: (result.host.casefold(), result.status))
    return HostPerfCollectorStatusBatch(
        inventory_series_count=inventory_count,
        result_count=len(results),
        checked_at=checked_at,
        results=results,
    )


def _validate_perf_trend_windows(
    baseline_start: datetime,
    baseline_end: datetime,
    comparison_start: datetime,
    comparison_end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    max_points: int,
) -> Tuple[int, int]:
    if baseline_end >= comparison_start:
        raise ValueError("baseline and comparison windows must not overlap; baseline must come first")
    baseline_expected = _validate_perf_window(
        baseline_start,
        baseline_end,
        step_seconds,
        rate_window_seconds,
        max_points,
    )
    comparison_expected = _validate_perf_window(
        comparison_start,
        comparison_end,
        step_seconds,
        rate_window_seconds,
        max_points,
    )
    return baseline_expected, comparison_expected


def analyze_host_perf_hardware_trend(
    provider: HostPrometheusProvider,
    host: str,
    match_labels: Mapping[str, str],
    baseline_start: datetime,
    baseline_end: datetime,
    comparison_start: datetime,
    comparison_end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float = 95,
    minimum_samples: int = 100,
    minimum_coverage: float = 0.8,
    max_points: int = 10000,
    cpu_filter: Optional[str] = None,
) -> HostPerfTrendReport:
    _validate_cpu_filter(cpu_filter)
    _validate_perf_quality_options(percentile_value, minimum_samples, minimum_coverage)
    baseline_expected, comparison_expected = _validate_perf_trend_windows(
        baseline_start,
        baseline_end,
        comparison_start,
        comparison_end,
        step_seconds,
        rate_window_seconds,
        max_points,
    )
    target = provider.resolve_target(host, match_labels)
    baseline_series = provider.perf_counter_series(
        target=target,
        match_labels=match_labels,
        start=baseline_start,
        end=baseline_end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        max_points=max_points,
        metric_names=PERF_HARDWARE_METRICS,
        cpu_filter=cpu_filter,
    )
    comparison_series = provider.perf_counter_series(
        target=target,
        match_labels=match_labels,
        start=comparison_start,
        end=comparison_end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        max_points=max_points,
        metric_names=PERF_HARDWARE_METRICS,
        cpu_filter=cpu_filter,
    )
    return analyze_perf_hardware_trend(
        identity=target.identity,
        baseline_series=baseline_series,
        comparison_series=comparison_series,
        baseline_start=baseline_start,
        baseline_end=baseline_end,
        comparison_start=comparison_start,
        comparison_end=comparison_end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        percentile_value=percentile_value,
        minimum_samples=minimum_samples,
        minimum_coverage=minimum_coverage,
        baseline_expected_samples=baseline_expected,
        comparison_expected_samples=comparison_expected,
        cpu_filter=cpu_filter,
    )


def analyze_hosts_perf_hardware_trend(
    provider: HostPrometheusProvider,
    match_labels: Mapping[str, str],
    baseline_start: datetime,
    baseline_end: datetime,
    comparison_start: datetime,
    comparison_end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float = 95,
    minimum_samples: int = 100,
    minimum_coverage: float = 0.8,
    max_points: int = 10000,
    max_targets: int = 64,
    cpu_filter: Optional[str] = None,
) -> HostPerfTrendBatch:
    _validate_cpu_filter(cpu_filter)
    _validate_perf_quality_options(percentile_value, minimum_samples, minimum_coverage)
    _validate_perf_trend_windows(
        baseline_start,
        baseline_end,
        comparison_start,
        comparison_end,
        step_seconds,
        rate_window_seconds,
        max_points,
    )
    inventory_count, entries = _inventory_targets(provider, match_labels, max_targets)
    results = []
    for entry in entries:
        if entry.target is None:
            results.append(
                HostPerfTrendResult(
                    host=entry.host,
                    status=entry.status,
                    identity=entry.identity,
                    raw_labels=entry.raw_labels,
                    error=entry.error,
                )
            )
            continue
        try:
            report = analyze_host_perf_hardware_trend(
                provider=provider,
                host=entry.host,
                match_labels=match_labels,
                baseline_start=baseline_start,
                baseline_end=baseline_end,
                comparison_start=comparison_start,
                comparison_end=comparison_end,
                step_seconds=step_seconds,
                rate_window_seconds=rate_window_seconds,
                percentile_value=percentile_value,
                minimum_samples=minimum_samples,
                minimum_coverage=minimum_coverage,
                max_points=max_points,
                cpu_filter=cpu_filter,
            )
        except (HostIdentityError, PrometheusReadError, ValueError) as error:
            results.append(
                HostPerfTrendResult(
                    host=entry.host,
                    status=_batch_error_status(error),
                    identity=entry.identity,
                    raw_labels=entry.raw_labels,
                    error=str(error),
                )
            )
        else:
            results.append(
                HostPerfTrendResult(
                    host=entry.host,
                    status="ok",
                    identity=report.identity,
                    report=report,
                )
            )

    results.sort(key=lambda result: (result.host.casefold(), result.status))
    return HostPerfTrendBatch(
        inventory_series_count=inventory_count,
        result_count=len(results),
        baseline_start=baseline_start,
        baseline_end=baseline_end,
        comparison_start=comparison_start,
        comparison_end=comparison_end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        percentile=percentile_value,
        minimum_samples=minimum_samples,
        minimum_coverage=minimum_coverage,
        cpu_filter=cpu_filter,
        results=results,
    )
