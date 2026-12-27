import math
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from .analysis import expected_sample_count, percentile
from .exporter_metrics import EXPORTER_STATUS_METRICS, PCP_IO_SIGNALS, ebpf_signal_definitions
from .exporter_models import (
    ExporterFamilyStatus,
    HostExporterBatch,
    HostExporterReport,
    HostExporterResult,
    HostExporterScenarioSummary,
    HostExporterSignalSummary,
    HostExporterStatusBatch,
    HostExporterStatusReport,
    HostExporterStatusResult,
)
from .exporter_prometheus import (
    ExporterTarget,
    HostExporterPrometheusProvider,
    build_ebpf_histogram_query,
    build_ebpf_llc_rate_query,
    build_pcp_io_pressure_query,
)
from .prometheus import HostTargetNotFound

_TARGET_LABELS = {"instance", "job", "hostname", "node", "nodename", "pod", "pod_ip", "source_metric", "__name__"}


@dataclass
class _ObservedSeries:
    alias: str
    labels: Dict[str, str]
    points: Dict[float, float]
    invalid_count: int


def _validate_analysis_options(
    start: datetime,
    end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    minimum_samples: int,
    minimum_coverage: float,
    max_points: int,
) -> int:
    if end <= start:
        raise ValueError("analysis end must be after start")
    if step_seconds <= 0 or rate_window_seconds <= 0:
        raise ValueError("step and rate window must be positive")
    if minimum_samples < 1 or not 0 <= minimum_coverage <= 1:
        raise ValueError("minimum samples must be positive and coverage must be between zero and one")
    if max_points < 1:
        raise ValueError("max_points must be positive")
    expected = expected_sample_count(start.timestamp(), end.timestamp(), step_seconds)
    if expected > max_points:
        raise ValueError("query would return {} points, above the configured limit of {}".format(expected, max_points))
    return expected


def _parse_points(series: Mapping[str, Any]) -> Tuple[Dict[float, float], int]:
    points: Dict[float, float] = {}
    invalid = 0
    values = series.get("values", [])
    if not isinstance(values, list):
        return points, 1
    for item in values:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            invalid += 1
            continue
        try:
            timestamp = float(item[0])
            value = float(item[1])
        except (TypeError, ValueError):
            invalid += 1
            continue
        if not math.isfinite(timestamp) or not math.isfinite(value):
            invalid += 1
            continue
        if timestamp in points:
            invalid += 1
            continue
        points[timestamp] = value
    return points, invalid


def _coverage(sample_count: int, expected_samples: int) -> float:
    if expected_samples <= 0:
        return 0.0
    return min(1.0, sample_count / expected_samples)


def _enough_data(
    sample_count: int,
    expected_samples: int,
    minimum_samples: int,
    minimum_coverage: float,
) -> bool:
    return sample_count >= minimum_samples and _coverage(sample_count, expected_samples) >= minimum_coverage


def _labels(series: Mapping[str, Any]) -> Dict[str, str]:
    metric = series.get("metric", {})
    if not isinstance(metric, dict):
        return {}
    return {str(name): str(value) for name, value in metric.items()}


def _target_for_series(
    labels: Mapping[str, str],
    targets_by_key: Mapping[Tuple[str, str], ExporterTarget],
    targets_by_instance: Mapping[str, Sequence[ExporterTarget]],
) -> Optional[ExporterTarget]:
    instance = labels.get("instance")
    if not instance:
        return None
    job = labels.get("job", "")
    target = targets_by_key.get((job, instance))
    if target is not None:
        return target
    candidates = targets_by_instance.get(instance, ())
    return candidates[0] if len(candidates) == 1 else None


def _make_target_lookups(
    targets: Sequence[ExporterTarget],
) -> Tuple[Dict[Tuple[str, str], ExporterTarget], Dict[str, List[ExporterTarget]]]:
    by_key = {target.key: target for target in targets}
    by_instance: Dict[str, List[ExporterTarget]] = defaultdict(list)
    for target in targets:
        by_instance[target.instance].append(target)
    return by_key, by_instance


def _summarize_target_series(
    series: Sequence[Mapping[str, Any]],
    target: ExporterTarget,
    definitions: Mapping[str, Any],
    expected_samples: int,
    minimum_samples: int,
    minimum_coverage: float,
) -> Tuple[List[HostExporterSignalSummary], Dict[str, List[_ObservedSeries]]]:
    grouped: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], List[_ObservedSeries]] = defaultdict(list)
    for item in series:
        labels = _labels(item)
        alias = labels.get("source_metric", "")
        definition = definitions.get(alias)
        if definition is None:
            continue
        points, invalid_count = _parse_points(item)
        retained_labels = {name: value for name, value in labels.items() if name not in ("source_metric", "__name__")}
        label_key = tuple(sorted(retained_labels.items()))
        grouped[(alias, label_key)].append(
            _ObservedSeries(
                alias=alias,
                labels=retained_labels,
                points=points,
                invalid_count=invalid_count,
            )
        )

    summaries = []
    observed_by_alias: Dict[str, List[_ObservedSeries]] = defaultdict(list)
    summary_by_key = {}
    for (alias, _label_key), observations in sorted(grouped.items()):
        definition = definitions[alias]
        if len(observations) != 1:
            observed = observations[0]
            summary = HostExporterSignalSummary(
                name=alias,
                metric_name=definition.metric_name,
                operation=definition.operation,
                unit=definition.unit,
                semantics_source=definition.semantics_source,
                status="ambiguous",
                labels=observed.labels,
                invalid_sample_count=sum(item.invalid_count for item in observations),
            )
            summaries.append(summary)
            continue

        observed = observations[0]
        values = list(observed.points.values())
        sample_count = len(values)
        enough = _enough_data(sample_count, expected_samples, minimum_samples, minimum_coverage)
        status = "available" if enough else "insufficient_data"
        summary = HostExporterSignalSummary(
            name=alias,
            metric_name=definition.metric_name,
            operation=definition.operation,
            unit=definition.unit,
            semantics_source=definition.semantics_source,
            status=status,
            labels=observed.labels,
            sample_count=sample_count,
            expected_sample_count=expected_samples,
            coverage=_coverage(sample_count, expected_samples),
            positive_interval_count=sum(1 for value in values if value > 0),
            invalid_sample_count=observed.invalid_count,
            p50=percentile(values, 50) if values else None,
            p95=percentile(values, 95) if values else None,
            maximum=max(values) if values else None,
        )
        summaries.append(summary)
        observed_by_alias[alias].append(observed)
        summary_by_key[(alias, tuple(sorted(observed.labels.items())))] = summary

    _mark_empty_histogram_quantiles(
        observed_by_alias,
        summary_by_key,
        definitions,
        expected_samples,
        minimum_samples,
        minimum_coverage,
    )
    return summaries, observed_by_alias


def _mark_empty_histogram_quantiles(
    observed_by_alias: Mapping[str, Sequence[_ObservedSeries]],
    summary_by_key: Mapping[Tuple[str, Tuple[Tuple[str, str], ...]], HostExporterSignalSummary],
    definitions: Mapping[str, Any],
    expected_samples: int,
    minimum_samples: int,
    minimum_coverage: float,
) -> None:
    for alias, definition in definitions.items():
        if definition.operation != "histogram_quantile":
            continue
        event_alias = next(
            (
                other_alias
                for other_alias, other_definition in definitions.items()
                if other_definition.operation == "histogram_event_rate"
                and other_definition.metric_name.rsplit("_", 1)[0] == definition.metric_name.rsplit("_", 1)[0]
            ),
            None,
        )
        if event_alias is None:
            continue
        events_by_labels = {tuple(sorted(item.labels.items())): item for item in observed_by_alias.get(event_alias, ())}
        for quantile_series in observed_by_alias.get(alias, ()):
            if quantile_series.points:
                continue
            labels_key = tuple(sorted(quantile_series.labels.items()))
            event_series = events_by_labels.get(labels_key)
            if event_series is None:
                continue
            event_values = list(event_series.points.values())
            if _enough_data(len(event_values), expected_samples, minimum_samples, minimum_coverage) and all(
                value <= 0 for value in event_values
            ):
                summary = summary_by_key.get((alias, labels_key))
                if summary is not None:
                    summary.status = "no_observations"


def _select_reportable_targets(
    provider: HostExporterPrometheusProvider,
    exporter: str,
    target_port: int,
    match_labels: Mapping[str, str],
    max_targets: int,
    namespace: Optional[str],
    host: Optional[str],
) -> Tuple[List[ExporterTarget], List[ExporterTarget]]:
    targets = provider.inventory_targets(
        exporter=exporter,
        target_port=target_port,
        match_labels=match_labels,
        max_targets=max_targets,
        namespace=namespace,
    )
    if not targets:
        raise HostTargetNotFound("no exporter targets found on the selected metrics port")
    selected = provider.select_targets(targets, host)
    return targets, selected


def _family_counts(
    rows: Sequence[Mapping[str, Any]],
) -> Dict[Tuple[str, str, str], int]:
    counts: Dict[Tuple[str, str, str], int] = defaultdict(int)
    for row in rows:
        labels = _labels(row)
        metric_name = labels.get("source_metric", "")
        instance = labels.get("instance", "")
        job = labels.get("job", "")
        value, _invalid = _parse_points({"values": [row.get("value", [])]})
        number = next(iter(value.values()), 0.0)
        if metric_name and instance:
            counts[(job, instance, metric_name)] += max(0, int(number))
    return counts


def analyze_exporter_status(
    provider: HostExporterPrometheusProvider,
    exporter: str,
    target_port: int,
    match_labels: Mapping[str, str],
    max_targets: int,
    checked_at: datetime,
    host: Optional[str] = None,
    namespace: Optional[str] = None,
) -> HostExporterStatusBatch:
    if exporter not in EXPORTER_STATUS_METRICS:
        raise ValueError("exporter must be pcp or ebpf")
    targets, selected = _select_reportable_targets(
        provider, exporter, target_port, match_labels, max_targets, namespace, host
    )
    family_names = EXPORTER_STATUS_METRICS[exporter]
    family_rows = provider.query_family_inventory(family_names, target_port, match_labels)
    counts = _family_counts(family_rows)

    configured_profiles: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
    if exporter == "ebpf":
        for row in provider.query_configured_profiles(target_port, match_labels):
            labels = _labels(row)
            instance = labels.get("instance", "")
            job = labels.get("job", "")
            name = labels.get("name")
            if instance and name:
                configured_profiles[(job, instance)].add(name)

    results = []
    for target in selected:
        family_statuses = {}
        available_count = 0
        for metric_name in family_names:
            count = counts.get((target.job or "", target.instance, metric_name), 0)
            family_statuses[metric_name] = ExporterFamilyStatus(
                metric_name=metric_name,
                status="available" if count > 0 else "missing",
                series_count=count,
            )
            if count > 0:
                available_count += 1

        if not target.up:
            status = "target_down"
        elif target.identity_status == "ambiguous":
            status = "ambiguous_target"
        elif target.identity is None:
            status = "unmapped_host"
        elif available_count == 0:
            status = "family_missing"
        elif available_count < len(family_names):
            status = "partial"
        else:
            status = "available"

        caveats = []
        if exporter == "ebpf":
            caveats.append(
                "configured profile names indicate exporter configuration only; they do not prove every BPF program attached"
            )
            caveats.append(
                "program-attached IDs do not identify a specific profile, so attachment by profile remains unknown"
            )
        if target.identity_status == "instance_fallback":
            caveats.append("PCP identity fell back to the scrape instance because no PCP hostname label was available")

        profiles = sorted(configured_profiles.get(target.key, set()))
        report = HostExporterStatusReport(
            exporter=exporter,
            identity=target.identity,
            target_instance=target.instance,
            target_job=target.job,
            target_up=target.up,
            identity_status=target.identity_status,
            checked_at=checked_at,
            status=status,
            families=family_statuses,
            configured_profiles=profiles,
            caveats=caveats,
            prometheus_infos=provider.prometheus_infos,
            prometheus_warnings=provider.prometheus_warnings,
        )
        results.append(
            HostExporterStatusResult(
                host=target.identity.name if target.identity else target.instance,
                status=status,
                identity=target.identity,
                raw_labels=target.labels,
                report=report,
                error=target.error,
            )
        )

    results.sort(key=lambda result: (result.host.casefold(), result.status))
    return HostExporterStatusBatch(
        exporter=exporter,
        inventory_series_count=provider.last_inventory_series_count,
        result_count=len(results),
        checked_at=checked_at,
        results=results,
    )


def _selected_query_labels(match_labels: Mapping[str, str], target: Optional[ExporterTarget]) -> Dict[str, str]:
    labels = dict(match_labels)
    if target is not None:
        labels["instance"] = target.instance
        if target.job:
            labels["job"] = target.job
    return labels


def _scenario_metrics_unavailable(
    scenario: str,
    expected_samples: int,
    caveats: Sequence[str],
    missing_signals: Sequence[str],
) -> HostExporterScenarioSummary:
    return HostExporterScenarioSummary(
        name=scenario,
        status="metrics_unavailable",
        expected_sample_count=expected_samples,
        missing_signals=list(missing_signals),
        caveats=list(caveats),
    )


def _pcp_io_scenario(
    observations: Mapping[str, Sequence[_ObservedSeries]],
    scenario: str,
    expected_samples: int,
    minimum_samples: int,
    minimum_coverage: float,
) -> HostExporterScenarioSummary:
    psi_items = observations.get("io_psi_some_5m", ())
    queue_items = observations.get("disk_queue_rate", ())
    missing = []
    if not psi_items:
        missing.append("io_psi_some_5m")
    if not queue_items:
        missing.append("disk_queue_rate")
    if not psi_items and not queue_items:
        return _scenario_metrics_unavailable(
            scenario,
            expected_samples,
            ["PCP I/O PSI and per-device queue metrics are both unavailable."],
            missing,
        )

    psi_points = psi_items[0].points if len(psi_items) == 1 else {}
    queue_points = [item.points for item in queue_items]
    psi_adequate = _enough_data(len(psi_points), expected_samples, minimum_samples, minimum_coverage)
    queue_adequate = any(
        _enough_data(len(points), expected_samples, minimum_samples, minimum_coverage) for points in queue_points
    )
    psi_positive = {timestamp for timestamp, value in psi_points.items() if value > 0}
    queue_positive = {timestamp for points in queue_points for timestamp, value in points.items() if value > 0}
    coincident = psi_positive.intersection(queue_positive)
    positive = psi_positive.union(queue_positive)
    coverage = _coverage(len(psi_points), expected_samples)

    caveats = [
        "PCP unit metadata is unspecified; raw gauges and counter rates are not converted or thresholded.",
        "I/O PSI is host-wide evidence and is not attributed to any individual device.",
    ]
    if len(psi_items) > 1:
        caveats.append("multiple PSI series resolve to one host; coincidence is suppressed as ambiguous")
    if not psi_adequate or not queue_adequate:
        status = "insufficient_data"
    elif missing:
        status = "partial_evidence"
    elif coincident:
        status = "evidence_coincident"
    elif positive:
        status = "partial_evidence"
    else:
        status = "no_activity_observed"

    supporting = []
    if psi_positive:
        supporting.append("io_psi_some_5m")
    if queue_positive:
        supporting.append("disk_queue_rate")
    return HostExporterScenarioSummary(
        name=scenario,
        status=status,
        valid_sample_count=len(psi_points),
        expected_sample_count=expected_samples,
        coverage=coverage,
        positive_interval_count=len(positive),
        coincident_interval_count=len(coincident),
        supporting_signals=supporting,
        missing_signals=missing,
        caveats=caveats,
    )


def _histogram_scenario(
    observations: Mapping[str, Sequence[_ObservedSeries]],
    definitions: Mapping[str, Any],
    scenario: str,
    expected_samples: int,
    minimum_samples: int,
    minimum_coverage: float,
) -> HostExporterScenarioSummary:
    quantile_aliases = [
        alias for alias, definition in definitions.items() if definition.operation == "histogram_quantile"
    ]
    event_aliases = [
        alias for alias, definition in definitions.items() if definition.operation == "histogram_event_rate"
    ]
    missing = [alias for alias in (*quantile_aliases, *event_aliases) if not observations.get(alias)]
    event_series = [item for alias in event_aliases for item in observations.get(alias, ())]
    quantile_series = [item for alias in quantile_aliases for item in observations.get(alias, ())]
    if not event_series:
        return _scenario_metrics_unavailable(
            scenario,
            expected_samples,
            ["The histogram event-count family is absent; no percentile or event rate is inferred."],
            missing,
        )

    event_points_by_labels = {tuple(sorted(item.labels.items())): item.points for item in event_series}
    quantile_points_by_labels = {tuple(sorted(item.labels.items())): item.points for item in quantile_series}
    positive_timestamps = {timestamp for item in event_series for timestamp, value in item.points.items() if value > 0}
    coincident_timestamps = set()
    for label_key, event_points in event_points_by_labels.items():
        quantile_points = quantile_points_by_labels.get(label_key, {})
        coincident_timestamps.update(
            timestamp for timestamp, value in event_points.items() if value > 0 and timestamp in quantile_points
        )

    coverages = [_coverage(len(item.points), expected_samples) for item in event_series]
    valid_counts = [len(item.points) for item in event_series]
    adequate = all(
        _enough_data(len(item.points), expected_samples, minimum_samples, minimum_coverage) for item in event_series
    )
    if not adequate:
        status = "insufficient_data"
    elif not positive_timestamps:
        status = "no_activity_observed"
    elif missing or len(coincident_timestamps) == 0:
        status = "partial_evidence"
    else:
        status = "activity_observed"

    caveats = [
        "Histogram quantiles are calculated from reset-safe bucket rates and remain per target and exported dimension.",
        "The measured probe boundary is not application end-to-end latency or causal attribution.",
    ]
    if missing:
        caveats.append("one or more quantile or event-rate families are unavailable; see missing_signals")
    return HostExporterScenarioSummary(
        name=scenario,
        status=status,
        valid_sample_count=min(valid_counts) if valid_counts else 0,
        expected_sample_count=expected_samples,
        coverage=min(coverages) if coverages else 0.0,
        positive_interval_count=len(positive_timestamps),
        coincident_interval_count=len(coincident_timestamps),
        supporting_signals=[alias for alias in event_aliases if observations.get(alias)],
        missing_signals=missing,
        caveats=caveats,
    )


def _series_for_target(
    series: Sequence[Mapping[str, Any]],
    target: ExporterTarget,
    targets_by_key: Mapping[Tuple[str, str], ExporterTarget],
    targets_by_instance: Mapping[str, Sequence[ExporterTarget]],
) -> List[Mapping[str, Any]]:
    return [item for item in series if _target_for_series(_labels(item), targets_by_key, targets_by_instance) is target]


def _analysis_caveats(exporter: str, scenario: str, target_up: bool) -> List[str]:
    caveats = []
    if not target_up:
        caveats.append("the exporter target is currently down; any values are retained historical samples")
    if exporter == "pcp":
        caveats.extend(
            [
                "PCP metric unit metadata is unspecified; raw values and counter rates are not converted or thresholded.",
                "host-wide pressure is not attributed to a device or workload.",
            ]
        )
    elif scenario == "block-io-latency":
        caveats.append("block-I/O latency spans the instrumented request issue-to-completion boundary.")
    elif scenario == "reclaim-latency":
        caveats.append("shrink_node duration is not process-attributed reclaim stall time.")
    elif scenario == "cephfs-latency":
        caveats.append("the measured CephFS operation boundary is not end-to-end storage latency.")
    elif scenario == "tcp-listener-pressure":
        caveats.extend(
            [
                "accept latency is accept-queue wait, not client response time.",
                "SYN-backlog histograms report observed backlog size, not retransmissions.",
            ]
        )
    return caveats


def analyze_exporter_scenario(
    provider: HostExporterPrometheusProvider,
    exporter: str,
    scenario: str,
    target_port: int,
    match_labels: Mapping[str, str],
    start: datetime,
    end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    minimum_samples: int = 10,
    minimum_coverage: float = 0.8,
    max_points: int = 10000,
    max_targets: int = 64,
    host: Optional[str] = None,
    namespace: Optional[str] = None,
    quantile: float = 0.95,
) -> HostExporterBatch:
    expected = _validate_analysis_options(
        start, end, step_seconds, rate_window_seconds, minimum_samples, minimum_coverage, max_points
    )
    if exporter == "pcp":
        if scenario != "io-pressure":
            raise ValueError("PCP supports only the io-pressure scenario")
        definitions = PCP_IO_SIGNALS
        expression = build_pcp_io_pressure_query(target_port, match_labels, rate_window_seconds)
    elif exporter == "ebpf":
        if scenario == "llc-trend":
            raise ValueError("use analyze_ebpf_llc_trend for the llc-trend scenario")
        definitions = ebpf_signal_definitions(scenario)
        expression = build_ebpf_histogram_query(scenario, target_port, match_labels, rate_window_seconds, quantile)
    else:
        raise ValueError("exporter must be pcp or ebpf")

    targets, selected = _select_reportable_targets(
        provider, exporter, target_port, match_labels, max_targets, namespace, host
    )
    query_labels = _selected_query_labels(match_labels, selected[0] if host else None)
    if host:
        if exporter == "pcp":
            expression = build_pcp_io_pressure_query(target_port, query_labels, rate_window_seconds)
        else:
            expression = build_ebpf_histogram_query(scenario, target_port, query_labels, rate_window_seconds, quantile)
    series = provider.query_range(expression, start, end, step_seconds, max_points)
    targets_by_key, targets_by_instance = _make_target_lookups(targets)

    results = []
    for target in selected:
        host_name = target.identity.name if target.identity is not None else target.instance
        if not target.up and target.identity is None:
            results.append(
                HostExporterResult(
                    host=host_name,
                    status="target_down",
                    raw_labels=target.labels,
                    error=target.error or "exporter target is down and has no current identity mapping",
                )
            )
            continue
        if target.identity_status == "ambiguous":
            results.append(
                HostExporterResult(
                    host=host_name,
                    status="ambiguous_target",
                    identity=target.identity,
                    raw_labels=target.labels,
                    error=target.error,
                )
            )
            continue
        if target.identity is None:
            results.append(
                HostExporterResult(
                    host=host_name,
                    status="target_down" if not target.up else "unmapped_host",
                    raw_labels=target.labels,
                    error=target.error,
                )
            )
            continue

        target_series = _series_for_target(series, target, targets_by_key, targets_by_instance)
        signal_summaries, observations = _summarize_target_series(
            target_series,
            target,
            definitions,
            expected,
            minimum_samples,
            minimum_coverage,
        )
        if exporter == "pcp":
            scenario_summary = _pcp_io_scenario(observations, scenario, expected, minimum_samples, minimum_coverage)
        else:
            scenario_summary = _histogram_scenario(
                observations,
                definitions,
                scenario,
                expected,
                minimum_samples,
                minimum_coverage,
            )

        caveats = _analysis_caveats(exporter, scenario, target.up)
        report = HostExporterReport(
            exporter=exporter,
            analysis_scenario=scenario,
            identity=target.identity,
            target_instance=target.instance,
            target_job=target.job,
            target_up=target.up,
            window_start=start,
            window_end=end,
            step_seconds=step_seconds,
            rate_window_seconds=rate_window_seconds,
            quantile=quantile if exporter == "ebpf" else None,
            minimum_samples=minimum_samples,
            minimum_coverage=minimum_coverage,
            signals=signal_summaries,
            scenario=scenario_summary,
            caveats=caveats,
            prometheus_infos=provider.prometheus_infos,
            prometheus_warnings=provider.prometheus_warnings,
        )
        results.append(
            HostExporterResult(
                host=host_name,
                status="ok",
                identity=target.identity,
                raw_labels=target.labels,
                report=report,
                error=target.error,
            )
        )

    results.sort(key=lambda result: (result.host.casefold(), result.status))
    return HostExporterBatch(
        exporter=exporter,
        analysis_scenario=scenario,
        inventory_series_count=provider.last_inventory_series_count,
        result_count=len(results),
        window_start=start,
        window_end=end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        quantile=quantile if exporter == "ebpf" else None,
        minimum_samples=minimum_samples,
        minimum_coverage=minimum_coverage,
        results=results,
    )


def analyze_ebpf_llc_trend(
    provider: HostExporterPrometheusProvider,
    target_port: int,
    match_labels: Mapping[str, str],
    baseline_start: datetime,
    baseline_end: datetime,
    comparison_start: datetime,
    comparison_end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float = 95,
    minimum_samples: int = 10,
    minimum_coverage: float = 0.8,
    max_points: int = 10000,
    max_targets: int = 64,
    host: Optional[str] = None,
    namespace: Optional[str] = None,
) -> HostExporterBatch:
    if baseline_end >= comparison_start:
        raise ValueError("baseline and comparison windows must not overlap; baseline must come first")
    baseline_expected = _validate_analysis_options(
        baseline_start,
        baseline_end,
        step_seconds,
        rate_window_seconds,
        minimum_samples,
        minimum_coverage,
        max_points,
    )
    comparison_expected = _validate_analysis_options(
        comparison_start,
        comparison_end,
        step_seconds,
        rate_window_seconds,
        minimum_samples,
        minimum_coverage,
        max_points,
    )
    if not 0 <= percentile_value <= 100:
        raise ValueError("percentile must be between zero and 100")

    targets, selected = _select_reportable_targets(
        provider, "ebpf", target_port, match_labels, max_targets, namespace, host
    )
    query_labels = _selected_query_labels(match_labels, selected[0] if host else None)
    baseline_query = build_ebpf_llc_rate_query(target_port, query_labels, rate_window_seconds)
    comparison_query = baseline_query
    baseline_series = provider.query_range(baseline_query, baseline_start, baseline_end, step_seconds, max_points)
    comparison_series = provider.query_range(
        comparison_query, comparison_start, comparison_end, step_seconds, max_points
    )
    targets_by_key, targets_by_instance = _make_target_lookups(targets)

    results = []
    definitions = ebpf_signal_definitions("llc-trend")
    for target in selected:
        host_name = target.identity.name if target.identity is not None else target.instance
        if not target.up and target.identity is None:
            results.append(
                HostExporterResult(
                    host=host_name,
                    status="target_down",
                    raw_labels=target.labels,
                    error=target.error or "exporter target is down and has no current identity mapping",
                )
            )
            continue
        if target.identity_status == "ambiguous":
            results.append(
                HostExporterResult(
                    host=host_name,
                    status="ambiguous_target",
                    identity=target.identity,
                    raw_labels=target.labels,
                    error=target.error,
                )
            )
            continue
        if target.identity is None:
            results.append(
                HostExporterResult(
                    host=host_name,
                    status="target_down" if not target.up else "unmapped_host",
                    raw_labels=target.labels,
                    error=target.error,
                )
            )
            continue

        baseline_for_target = _series_for_target(baseline_series, target, targets_by_key, targets_by_instance)
        comparison_for_target = _series_for_target(comparison_series, target, targets_by_key, targets_by_instance)
        baseline_by_key = _trend_series_map(baseline_for_target)
        comparison_by_key = _trend_series_map(comparison_for_target)
        signal_summaries = []
        all_keys = sorted(set(baseline_by_key) | set(comparison_by_key))
        valid_pairs = 0
        positive = False
        for alias, labels_key in all_keys:
            definition = definitions.get(alias)
            if definition is None:
                continue
            baseline_entry = baseline_by_key.get((alias, labels_key))
            comparison_entry = comparison_by_key.get((alias, labels_key))
            baseline_points, baseline_invalid = _parse_points(baseline_entry) if baseline_entry else ({}, 0)
            comparison_points, comparison_invalid = _parse_points(comparison_entry) if comparison_entry else ({}, 0)
            baseline_values = list(baseline_points.values())
            comparison_values = list(comparison_points.values())
            baseline_ok = _enough_data(len(baseline_values), baseline_expected, minimum_samples, minimum_coverage)
            comparison_ok = _enough_data(len(comparison_values), comparison_expected, minimum_samples, minimum_coverage)
            labels = dict(labels_key)
            signal_status = "available" if baseline_ok and comparison_ok else "insufficient_data"
            baseline_p95 = percentile(baseline_values, percentile_value) if baseline_values else None
            comparison_p95 = percentile(comparison_values, percentile_value) if comparison_values else None
            delta = comparison_p95 - baseline_p95 if baseline_p95 is not None and comparison_p95 is not None else None
            change = (delta / baseline_p95 * 100) if delta is not None and baseline_p95 not in (None, 0) else None
            if baseline_ok and comparison_ok:
                valid_pairs += 1
                positive = positive or any(value > 0 for value in baseline_values + comparison_values)
            signal_summaries.append(
                HostExporterSignalSummary(
                    name=alias,
                    metric_name=definition.metric_name,
                    operation=definition.operation,
                    unit=definition.unit,
                    semantics_source=definition.semantics_source,
                    status=signal_status,
                    labels=labels,
                    sample_count=len(baseline_values) + len(comparison_values),
                    expected_sample_count=baseline_expected + comparison_expected,
                    coverage=min(
                        _coverage(len(baseline_values), baseline_expected),
                        _coverage(len(comparison_values), comparison_expected),
                    ),
                    positive_interval_count=sum(1 for value in baseline_values + comparison_values if value > 0),
                    invalid_sample_count=baseline_invalid + comparison_invalid,
                    baseline_sample_count=len(baseline_values),
                    baseline_expected_sample_count=baseline_expected,
                    baseline_coverage=_coverage(len(baseline_values), baseline_expected),
                    comparison_sample_count=len(comparison_values),
                    comparison_expected_sample_count=comparison_expected,
                    comparison_coverage=_coverage(len(comparison_values), comparison_expected),
                    baseline_p95=baseline_p95,
                    comparison_p95=comparison_p95,
                    delta_p95=delta,
                    change_percent=change,
                )
            )

        if not signal_summaries:
            scenario_status = "metrics_unavailable"
        elif valid_pairs == 0:
            scenario_status = "insufficient_data"
        elif any(item.status != "available" for item in signal_summaries):
            scenario_status = "partial_evidence"
        elif positive:
            scenario_status = "activity_observed"
        else:
            scenario_status = "no_activity_observed"

        scenario_summary = HostExporterScenarioSummary(
            name="llc-trend",
            status=scenario_status,
            valid_sample_count=sum(item.comparison_sample_count for item in signal_summaries),
            expected_sample_count=comparison_expected * max(1, len(signal_summaries)),
            coverage=min((item.comparison_coverage for item in signal_summaries), default=0.0),
            positive_interval_count=sum(item.positive_interval_count for item in signal_summaries),
            supporting_signals=sorted({item.name for item in signal_summaries}),
            missing_signals=(
                ["matching same-event, same-CPU series across both windows"]
                if scenario_status in ("metrics_unavailable", "insufficient_data", "partial_evidence")
                else []
            ),
            caveats=[
                "LLC counters are raw, architecture/PMU-dependent rates with no time_enabled/time_running scaling.",
                "Only same-event, same-CPU comparisons are reported; no hit ratio or cross-event efficiency is derived.",
            ],
        )
        report = HostExporterReport(
            exporter="ebpf",
            analysis_scenario="llc-trend",
            identity=target.identity,
            target_instance=target.instance,
            target_job=target.job,
            target_up=target.up,
            window_start=baseline_start,
            window_end=baseline_end,
            comparison_start=comparison_start,
            comparison_end=comparison_end,
            step_seconds=step_seconds,
            rate_window_seconds=rate_window_seconds,
            quantile=percentile_value / 100.0,
            minimum_samples=minimum_samples,
            minimum_coverage=minimum_coverage,
            signals=signal_summaries,
            scenario=scenario_summary,
            caveats=_analysis_caveats("ebpf", "llc-trend", target.up)
            + ["baseline and comparison must be workload-matched and use unchanged exporter/PMU configuration"],
            prometheus_infos=provider.prometheus_infos,
            prometheus_warnings=provider.prometheus_warnings,
        )
        results.append(
            HostExporterResult(
                host=host_name,
                status="ok",
                identity=target.identity,
                raw_labels=target.labels,
                report=report,
                error=target.error,
            )
        )

    results.sort(key=lambda result: (result.host.casefold(), result.status))
    return HostExporterBatch(
        exporter="ebpf",
        analysis_scenario="llc-trend",
        inventory_series_count=provider.last_inventory_series_count,
        result_count=len(results),
        window_start=baseline_start,
        window_end=baseline_end,
        comparison_start=comparison_start,
        comparison_end=comparison_end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        quantile=percentile_value / 100.0,
        minimum_samples=minimum_samples,
        minimum_coverage=minimum_coverage,
        results=results,
    )


def _trend_series_map(
    series: Sequence[Mapping[str, Any]],
) -> Dict[Tuple[str, Tuple[Tuple[str, str], ...]], Mapping[str, Any]]:
    grouped: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], List[Mapping[str, Any]]] = defaultdict(list)
    for item in series:
        labels = _labels(item)
        alias = labels.get("source_metric", "")
        retained = {name: value for name, value in labels.items() if name not in ("source_metric", "__name__")}
        if alias:
            grouped[(alias, tuple(sorted(retained.items())))].append(item)
    return {key: values[0] for key, values in grouped.items() if len(values) == 1}
