from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from .analysis import _quality_status, _series_points, percentile
from .metrics import (
    CPU_PRESSURE_METRIC,
    FAMILY_METRIC_UNITS,
    MEMORY_PRESSURE_METRICS,
    PERFORMANCE_METRIC_UNITS,
    SCHEDSTAT_WAITING_METRIC,
    VMSTAT_METRIC_UNITS,
)
from .models import (
    HostIdentity,
    HostPerformanceAnalysisScenario,
    HostPerformanceReport,
    HostPerformanceScenario,
    HostSignalSummary,
    ResourceAssessment,
)

CPU_SCENARIO = "cpu_scheduling_delay"
MEMORY_SCENARIO = "memory_pressure_reclaim"
ALL_SCENARIO = "all"
SCENARIO_CAVEAT = "coincident host-wide signals are not workload attribution or causal proof"


def _raw_points(series: Mapping[str, Any]) -> Tuple[Dict[float, float], int]:
    raw_values = series.get("values", [])
    raw_count = len(raw_values) if isinstance(raw_values, list) else 0
    points = _series_points(series)
    invalid_count = max(0, raw_count - len(points))
    nonnegative = {}
    for timestamp, value in points.items():
        if value < 0:
            invalid_count += 1
            continue
        nonnegative[timestamp] = value
    return nonnegative, invalid_count


def _summarize_metric(
    metric_name: str,
    unit: str,
    series: Sequence[Mapping[str, Any]],
    expected_samples: int,
    percentile_value: float,
    minimum_samples: int,
    minimum_coverage: float,
    allowed_timestamps: Optional[Set[float]] = None,
    extra_caveats: Optional[List[str]] = None,
) -> Tuple[HostSignalSummary, Dict[float, float]]:
    caveats = list(extra_caveats or [])
    if not series:
        caveats.append("no matching series returned; missing is not a zero-valued signal")
        return (
            HostSignalSummary(
                metric_name=metric_name,
                unit=unit,
                status="missing",
                expected_sample_count=expected_samples,
                caveats=caveats,
            ),
            {},
        )
    if len(series) != 1:
        caveats.append("query returned {} series for one metric; expected exactly one".format(len(series)))
        return (
            HostSignalSummary(
                metric_name=metric_name,
                unit=unit,
                status="ambiguous",
                expected_sample_count=expected_samples,
                caveats=caveats,
            ),
            {},
        )

    points, invalid_count = _raw_points(series[0])
    if allowed_timestamps is not None:
        points = {timestamp: value for timestamp, value in points.items() if timestamp in allowed_timestamps}
    if invalid_count:
        caveats.append(
            "discarded {} malformed, nonfinite, duplicate-timestamp, or negative samples".format(invalid_count)
        )
    if not points:
        caveats.append("the series contains no valid aligned samples")
        return (
            HostSignalSummary(
                metric_name=metric_name,
                unit=unit,
                status="insufficient_data",
                expected_sample_count=expected_samples,
                invalid_sample_count=invalid_count,
                caveats=caveats,
            ),
            {},
        )

    values = list(points.values())
    sample_count = len(values)
    coverage = min(1.0, sample_count / expected_samples) if expected_samples > 0 else 0.0
    quality_problem = _quality_status(sample_count, expected_samples, minimum_samples, minimum_coverage)
    status = "insufficient_data" if quality_problem else "available"
    if quality_problem:
        caveats.append(quality_problem)

    return (
        HostSignalSummary(
            metric_name=metric_name,
            unit=unit,
            status=status,
            sample_count=sample_count,
            expected_sample_count=expected_samples,
            coverage=coverage,
            p50_rate=percentile(values, 50),
            percentile_rate=percentile(values, percentile_value),
            max_rate=max(values),
            positive_interval_count=sum(value > 0 for value in values),
            invalid_sample_count=invalid_count,
            caveats=caveats,
        ),
        points,
    )


def _metric_series_by_name(series: Sequence[Mapping[str, Any]]) -> Dict[str, List[Mapping[str, Any]]]:
    by_name: Dict[str, List[Mapping[str, Any]]] = {}
    for item in series:
        labels = item.get("metric", {})
        name = labels.get("source_metric") if isinstance(labels, dict) else None
        if isinstance(name, str) and name in FAMILY_METRIC_UNITS:
            by_name.setdefault(name, []).append(item)
    return by_name


def _scheduler_valid_timestamps(
    topology_series: Sequence[Mapping[str, Any]],
    completeness_series: Sequence[Mapping[str, Any]],
) -> Tuple[Set[float], List[str]]:
    caveats = []
    if len(topology_series) != 1:
        return set(), ["logical CPU topology must resolve to exactly one series for scheduler validation"]

    checks: Dict[str, Mapping[str, Any]] = {}
    duplicate_checks = False
    for item in completeness_series:
        labels = item.get("metric", {})
        check = labels.get("check") if isinstance(labels, dict) else None
        if check not in ("cpu_count", "max_per_cpu_series"):
            continue
        if check in checks:
            duplicate_checks = True
        checks[check] = item
    required_checks = {"cpu_count", "max_per_cpu_series"}
    if duplicate_checks or set(checks) != required_checks:
        return set(), ["scheduler per-CPU count and duplicate-series checks are incomplete or ambiguous"]

    topology = _series_points(topology_series[0])
    count_points = _series_points(checks["cpu_count"])
    multiplicity_points = _series_points(checks["max_per_cpu_series"])
    common_timestamps = set.intersection(set(topology), set(count_points), set(multiplicity_points))
    valid = set()
    for timestamp in common_timestamps:
        cpu_count = count_points[timestamp]
        multiplicity = multiplicity_points[timestamp]
        topology_count = topology[timestamp]
        if (
            topology_count >= 1
            and topology_count.is_integer()
            and cpu_count.is_integer()
            and cpu_count == topology_count
            and multiplicity.is_integer()
            and multiplicity == 1
        ):
            valid.add(timestamp)
    if not valid:
        caveats.append("no timestamps have complete, nonduplicated scheduler data matching CPU topology")
    return valid, caveats


def _summarize_family(
    series: Sequence[Mapping[str, Any]],
    expected_samples: int,
    percentile_value: float,
    minimum_samples: int,
    minimum_coverage: float,
    metric_units: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, HostSignalSummary], Dict[str, Dict[float, float]]]:
    by_name = _metric_series_by_name(series)
    summaries = {}
    points_by_name = {}
    for metric_name, unit in (metric_units or FAMILY_METRIC_UNITS).items():
        summary, points = _summarize_metric(
            metric_name,
            unit,
            by_name.get(metric_name, []),
            expected_samples,
            percentile_value,
            minimum_samples,
            minimum_coverage,
        )
        summaries[metric_name] = summary
        points_by_name[metric_name] = points
    return summaries, points_by_name


def _group_evidence(
    metric_names: Sequence[str],
    summaries: Mapping[str, HostSignalSummary],
    points_by_name: Mapping[str, Dict[float, float]],
    expected_samples: int,
    minimum_samples: int,
    minimum_coverage: float,
) -> Dict[str, Any]:
    available = [name for name in metric_names if summaries[name].status == "available"]
    unavailable_statuses = {summaries[name].status for name in metric_names if name not in available}
    caveats = []
    for name in metric_names:
        summary = summaries[name]
        if summary.status != "available":
            caveats.append("{} is {}".format(name, summary.status))
    if not available:
        status = (
            "insufficient_data"
            if "insufficient_data" in unavailable_statuses or "ambiguous" in unavailable_statuses
            else "missing"
        )
        return {
            "status": status,
            "timestamps": set(),
            "positive_timestamps": set(),
            "metric_names": available,
            "caveats": caveats,
        }

    timestamps = set.intersection(*(set(points_by_name[name]) for name in available))
    quality_problem = _quality_status(len(timestamps), expected_samples, minimum_samples, minimum_coverage)
    if quality_problem:
        caveats.append(quality_problem)
        status = "insufficient_data"
    else:
        status = "available"
    positive_timestamps = {
        timestamp for timestamp in timestamps if any(points_by_name[name][timestamp] > 0 for name in available)
    }
    return {
        "status": status,
        "timestamps": timestamps,
        "positive_timestamps": positive_timestamps,
        "metric_names": available,
        "caveats": caveats,
    }


def _scenario(
    name: str,
    first_group: Dict[str, Any],
    second_group: Dict[str, Any],
    expected_samples: int,
    minimum_samples: int,
    minimum_coverage: float,
) -> HostPerformanceScenario:
    groups = [first_group, second_group]
    available = [group for group in groups if group["status"] == "available"]
    caveats = [SCENARIO_CAVEAT]
    caveats.extend(caveat for group in groups for caveat in group["caveats"])

    if len(available) == 2:
        timestamps = set.intersection(*(group["timestamps"] for group in available))
        quality_problem = _quality_status(len(timestamps), expected_samples, minimum_samples, minimum_coverage)
        if quality_problem:
            status = "insufficient_data"
            caveats.append("common signal timestamps do not meet the minimum coverage gate")
            caveats.append(quality_problem)
            positives = set()
            coincident = set()
        else:
            first_positive = first_group["positive_timestamps"].intersection(timestamps)
            second_positive = second_group["positive_timestamps"].intersection(timestamps)
            positives = first_positive.union(second_positive)
            coincident = first_positive.intersection(second_positive)
            if coincident:
                status = "host_signals_coincident"
            elif positives:
                status = "single_signal_observed"
            else:
                status = "no_host_signal_observed"
        valid_count = len(timestamps)
    elif len(available) == 1:
        group = available[0]
        timestamps = group["timestamps"]
        positives = group["positive_timestamps"]
        coincident = set()
        valid_count = len(timestamps)
        other = second_group if group is first_group else first_group
        if positives:
            status = "single_signal_observed"
        elif other["status"] == "insufficient_data":
            status = "insufficient_data"
        else:
            status = "metrics_unavailable"
    else:
        timestamps = set()
        positives = set()
        coincident = set()
        valid_count = 0
        status = (
            "insufficient_data"
            if any(group["status"] == "insufficient_data" for group in groups)
            else "metrics_unavailable"
        )

    coverage = min(1.0, valid_count / expected_samples) if expected_samples > 0 else 0.0
    supporting = sorted(
        {
            name
            for group in available
            for name in group["metric_names"]
            if group["positive_timestamps"].intersection(positives)
        }
    )
    return HostPerformanceScenario(
        name=name,
        status=status,
        valid_interval_count=valid_count,
        expected_sample_count=expected_samples,
        coverage=coverage,
        positive_interval_count=len(positives),
        coincident_interval_count=len(coincident),
        supporting_signals=supporting,
        caveats=caveats,
    )


def analyze_performance_signals(
    identity: HostIdentity,
    cpu_context: ResourceAssessment,
    memory_context: ResourceAssessment,
    window_start: datetime,
    window_end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float,
    minimum_samples: int,
    minimum_coverage: float,
    expected_samples: int,
    cpu_topology_series: Sequence[Mapping[str, Any]],
    scheduler_wait_series: Sequence[Mapping[str, Any]],
    scheduler_completeness_series: Sequence[Mapping[str, Any]],
    pressure_series: Sequence[Mapping[str, Any]],
    vmstat_series: Sequence[Mapping[str, Any]],
    analysis_scenario: HostPerformanceAnalysisScenario = ALL_SCENARIO,
) -> HostPerformanceReport:
    if not 0 <= percentile_value <= 100:
        raise ValueError("percentile must be between 0 and 100")
    if minimum_samples < 1 or not 0 <= minimum_coverage <= 1:
        raise ValueError("sample requirements must be positive and coverage must be between zero and one")

    if analysis_scenario not in (CPU_SCENARIO, MEMORY_SCENARIO, ALL_SCENARIO):
        raise ValueError("analysis_scenario must be cpu_scheduling_delay, memory_pressure_reclaim, or all")

    include_cpu = analysis_scenario in (CPU_SCENARIO, ALL_SCENARIO)
    include_memory = analysis_scenario in (MEMORY_SCENARIO, ALL_SCENARIO)
    family_metric_units = {}
    if include_cpu:
        family_metric_units[CPU_PRESSURE_METRIC] = FAMILY_METRIC_UNITS[CPU_PRESSURE_METRIC]
    if include_memory:
        family_metric_units.update(
            {
                metric_name: FAMILY_METRIC_UNITS[metric_name]
                for metric_name in (*MEMORY_PRESSURE_METRICS, *VMSTAT_METRIC_UNITS)
            }
        )

    signals = {}
    points_by_name = {}
    if include_cpu:
        valid_scheduler_timestamps, scheduler_caveats = _scheduler_valid_timestamps(
            cpu_topology_series, scheduler_completeness_series
        )
        scheduler_summary, scheduler_points = _summarize_metric(
            SCHEDSTAT_WAITING_METRIC,
            PERFORMANCE_METRIC_UNITS[SCHEDSTAT_WAITING_METRIC],
            scheduler_wait_series,
            expected_samples,
            percentile_value,
            minimum_samples,
            minimum_coverage,
            allowed_timestamps=valid_scheduler_timestamps,
            extra_caveats=scheduler_caveats,
        )
        signals[SCHEDSTAT_WAITING_METRIC] = scheduler_summary
        points_by_name[SCHEDSTAT_WAITING_METRIC] = scheduler_points

    family_summaries, family_points = _summarize_family(
        [*pressure_series, *vmstat_series],
        expected_samples,
        percentile_value,
        minimum_samples,
        minimum_coverage,
        family_metric_units,
    )
    signals.update(family_summaries)
    points_by_name.update(family_points)

    scenarios = []
    if include_cpu:
        cpu_scheduler_group = _group_evidence(
            [SCHEDSTAT_WAITING_METRIC],
            signals,
            points_by_name,
            expected_samples,
            minimum_samples,
            minimum_coverage,
        )
        cpu_pressure_group = _group_evidence(
            [CPU_PRESSURE_METRIC],
            signals,
            points_by_name,
            expected_samples,
            minimum_samples,
            minimum_coverage,
        )
        scenarios.append(
            _scenario(
                CPU_SCENARIO,
                cpu_scheduler_group,
                cpu_pressure_group,
                expected_samples,
                minimum_samples,
                minimum_coverage,
            )
        )
    if include_memory:
        memory_pressure_group = _group_evidence(
            list(MEMORY_PRESSURE_METRICS),
            signals,
            points_by_name,
            expected_samples,
            minimum_samples,
            minimum_coverage,
        )
        memory_activity_group = _group_evidence(
            list(VMSTAT_METRIC_UNITS),
            signals,
            points_by_name,
            expected_samples,
            minimum_samples,
            minimum_coverage,
        )
        scenarios.append(
            _scenario(
                MEMORY_SCENARIO,
                memory_pressure_group,
                memory_activity_group,
                expected_samples,
                minimum_samples,
                minimum_coverage,
            )
        )

    return HostPerformanceReport(
        identity=identity,
        analysis_scenario=analysis_scenario,
        window_start=window_start,
        window_end=window_end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        percentile=percentile_value,
        minimum_samples=minimum_samples,
        minimum_coverage=minimum_coverage,
        cpu_context=cpu_context,
        memory_context=memory_context,
        signals=signals,
        scenarios=scenarios,
        caveats=[
            "node-wide metrics do not identify a process, container, or application",
            "host signal coincidence is not a causal diagnosis or an automatic remediation",
        ],
    )
