import math
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from .analysis import _quality_status, _series_points, percentile
from .metrics import (
    CPU_PRESSURE_METRIC,
    MEMORY_PRESSURE_METRICS,
    PERF_COLLECTOR_SUCCESS_METRIC,
    PERF_COUNTER_METRICS,
    PERF_FAULT_METRICS,
    PERF_HARDWARE_METRICS,
    PERF_METRIC_UNITS,
    PERF_PER_CPU_METRICS,
    PERF_SCENARIO_METRICS,
    PERF_SCHEDULER_METRICS,
    SCHEDSTAT_WAITING_METRIC,
)
from .models import (
    HostIdentity,
    HostPerfAnalysisScenario,
    HostPerfCollectorFamilyStatus,
    HostPerfCollectorStatusReport,
    HostPerfMetricSummary,
    HostPerfReport,
    HostPerfScenarioSummary,
    HostPerfTrendMetricSummary,
    HostPerfTrendReport,
)


def _raw_perf_points(series: Mapping[str, Any]) -> Tuple[Dict[float, float], int]:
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


def _series_by_metric(series: Sequence[Mapping[str, Any]]) -> Dict[str, List[Mapping[str, Any]]]:
    by_metric: Dict[str, List[Mapping[str, Any]]] = {}
    for item in series:
        labels = item.get("metric", {})
        metric_name = labels.get("source_metric") if isinstance(labels, dict) else None
        if isinstance(metric_name, str) and metric_name in PERF_METRIC_UNITS:
            by_metric.setdefault(metric_name, []).append(item)
    return by_metric


def _metric_summary(
    metric_name: str,
    series: Sequence[Mapping[str, Any]],
    expected_samples: int,
    percentile_value: float,
    minimum_samples: int,
    minimum_coverage: float,
) -> Tuple[HostPerfMetricSummary, Any]:
    is_per_cpu = metric_name in PERF_PER_CPU_METRICS
    if not series:
        return (
            HostPerfMetricSummary(
                metric_name=metric_name,
                unit=PERF_METRIC_UNITS[metric_name],
                status="missing",
                expected_sample_count=expected_samples if not is_per_cpu else 0,
                caveats=["no matching series returned; missing is not a zero-valued counter"],
            ),
            {},
        )

    caveats = []
    if is_per_cpu:
        per_cpu_series = {}
        for item in series:
            labels = item.get("metric", {})
            cpu = labels.get("cpu") if isinstance(labels, dict) else None
            if not isinstance(cpu, str) or not cpu.isdigit():
                return (
                    HostPerfMetricSummary(
                        metric_name=metric_name,
                        unit=PERF_METRIC_UNITS[metric_name],
                        status="ambiguous",
                        series_count=len(series),
                        caveats=["per-CPU series must have a numeric cpu label"],
                    ),
                    {},
                )
            if cpu in per_cpu_series:
                return (
                    HostPerfMetricSummary(
                        metric_name=metric_name,
                        unit=PERF_METRIC_UNITS[metric_name],
                        status="ambiguous",
                        series_count=len(series),
                        cpu_series_count=len(per_cpu_series),
                        expected_sample_count=expected_samples * len(per_cpu_series),
                        caveats=[
                            "multiple raw series returned for cpu={!r}; refusing to combine duplicate writers".format(
                                cpu
                            )
                        ],
                    ),
                    {},
                )
            per_cpu_series[cpu] = item

        points_by_cpu = {}
        all_values = []
        sample_count = 0
        invalid_count = 0
        quality_problems = []
        expected_sample_count = expected_samples * len(per_cpu_series)
        for cpu, item in per_cpu_series.items():
            points, cpu_invalid_count = _raw_perf_points(item)
            points_by_cpu[cpu] = points
            all_values.extend(points.values())
            sample_count += len(points)
            invalid_count += cpu_invalid_count
            quality_problem = _quality_status(
                len(points),
                expected_samples,
                minimum_samples,
                minimum_coverage,
            )
            if quality_problem:
                quality_problems.append("cpu {}: {}".format(cpu, quality_problem))

        if invalid_count:
            caveats.append(
                "discarded {} malformed, nonfinite, duplicate-timestamp, or negative rate samples".format(invalid_count)
            )
        if quality_problems:
            caveats.extend(quality_problems)
        caveats.append("coverage covers returned CPU series only; completeness of the host CPU set is not inferred")
        coverage = min(1.0, sample_count / expected_sample_count) if expected_sample_count else 0.0
        status = "insufficient_data" if quality_problems or not all_values else "available"
        summary = HostPerfMetricSummary(
            metric_name=metric_name,
            unit=PERF_METRIC_UNITS[metric_name],
            status=status,
            series_count=len(series),
            cpu_series_count=len(per_cpu_series),
            sample_count=sample_count,
            expected_sample_count=expected_sample_count,
            coverage=coverage,
            p50_rate=percentile(all_values, 50) if all_values else None,
            percentile_rate=percentile(all_values, percentile_value) if all_values else None,
            max_rate=max(all_values) if all_values else None,
            positive_sample_count=sum(value > 0 for value in all_values),
            invalid_sample_count=invalid_count,
            caveats=caveats,
        )
        return summary, points_by_cpu

    if len(series) != 1:
        return (
            HostPerfMetricSummary(
                metric_name=metric_name,
                unit=PERF_METRIC_UNITS[metric_name],
                status="ambiguous",
                series_count=len(series),
                caveats=["multiple series matched a host-level metric; refusing to combine them"],
            ),
            {},
        )

    points, invalid_count = _raw_perf_points(series[0])
    quality_problem = _quality_status(
        len(points),
        expected_samples,
        minimum_samples,
        minimum_coverage,
    )
    if invalid_count:
        caveats.append(
            "discarded {} malformed, nonfinite, duplicate-timestamp, or negative rate samples".format(invalid_count)
        )
    if quality_problem:
        caveats.append(quality_problem)
    values = list(points.values())
    coverage = min(1.0, len(values) / expected_samples) if expected_samples else 0.0
    summary = HostPerfMetricSummary(
        metric_name=metric_name,
        unit=PERF_METRIC_UNITS[metric_name],
        status="insufficient_data" if quality_problem or not values else "available",
        series_count=1,
        sample_count=len(values),
        expected_sample_count=expected_samples,
        coverage=coverage,
        p50_rate=percentile(values, 50) if values else None,
        percentile_rate=percentile(values, percentile_value) if values else None,
        max_rate=max(values) if values else None,
        positive_sample_count=sum(value > 0 for value in values),
        invalid_sample_count=invalid_count,
        caveats=caveats,
    )
    return summary, points


def _scenario_input_status(
    summaries: Mapping[str, HostPerfMetricSummary],
    required_metrics: Sequence[str],
) -> Optional[str]:
    statuses = [summaries[name].status for name in required_metrics]
    if any(status in ("missing", "ambiguous") for status in statuses):
        return "metrics_unavailable"
    if any(status == "insufficient_data" for status in statuses):
        return "insufficient_data"
    return None


def _scenario_summary(
    analysis_scenario: HostPerfAnalysisScenario,
    summaries: Mapping[str, HostPerfMetricSummary],
    points_by_metric: Mapping[str, Any],
    expected_samples: int,
    minimum_samples: int,
    minimum_coverage: float,
) -> HostPerfScenarioSummary:
    if analysis_scenario == "scheduler-pressure":
        required_metrics = (
            PERF_SCHEDULER_METRICS[1],
            SCHEDSTAT_WAITING_METRIC,
            CPU_PRESSURE_METRIC,
        )
        unavailable_status = _scenario_input_status(summaries, required_metrics)
        if unavailable_status:
            return HostPerfScenarioSummary(
                name=analysis_scenario,
                status=unavailable_status,
                caveats=["migration, scheduler-wait, and CPU-PSI evidence must be available and sufficiently covered"],
            )

        migration_by_cpu = points_by_metric[PERF_SCHEDULER_METRICS[1]]
        wait_by_cpu = points_by_metric[SCHEDSTAT_WAITING_METRIC]
        pressure_points = points_by_metric[CPU_PRESSURE_METRIC]
        common_cpus = sorted(set(migration_by_cpu).intersection(wait_by_cpu))
        if not common_cpus:
            return HostPerfScenarioSummary(
                name=analysis_scenario,
                status="metrics_unavailable",
                caveats=["no common per-CPU series exist for migrations and scheduler wait"],
            )

        valid_count = 0
        positive_count = 0
        coincident_count = 0
        supporting_signals: Set[str] = set()
        quality_failed = False
        for cpu in common_cpus:
            timestamps = sorted(set(migration_by_cpu[cpu]).intersection(wait_by_cpu[cpu]).intersection(pressure_points))
            valid_count += len(timestamps)
            if _quality_status(len(timestamps), expected_samples, minimum_samples, minimum_coverage):
                quality_failed = True
            for timestamp in timestamps:
                values = {
                    PERF_SCHEDULER_METRICS[1]: migration_by_cpu[cpu][timestamp],
                    SCHEDSTAT_WAITING_METRIC: wait_by_cpu[cpu][timestamp],
                    CPU_PRESSURE_METRIC: pressure_points[timestamp],
                }
                positive = {name for name, value in values.items() if value > 0}
                if positive:
                    positive_count += 1
                    supporting_signals.update(positive)
                if len(positive) == len(required_metrics):
                    coincident_count += 1

        expected_count = expected_samples * len(common_cpus)
        coverage = min(1.0, valid_count / expected_count) if expected_count else 0.0
        if quality_failed or not valid_count:
            status = "insufficient_data"
        elif coincident_count:
            status = "evidence_coincident"
        elif positive_count:
            status = "partial_evidence"
        else:
            status = "no_evidence_observed"
        return HostPerfScenarioSummary(
            name=analysis_scenario,
            status=status,
            valid_sample_count=valid_count,
            expected_sample_count=expected_count,
            coverage=coverage,
            positive_sample_count=positive_count,
            coincident_sample_count=coincident_count,
            supporting_signals=sorted(supporting_signals),
            caveats=[
                "a coincident CPU-time sample is host evidence, not proof that migration caused latency",
                "CPU coverage is limited to returned common CPU labels",
            ],
        )

    required_metrics = (PERF_FAULT_METRICS[1], "node_vmstat_pgmajfault")
    unavailable_status = _scenario_input_status(summaries, required_metrics)
    psi_metrics = [
        metric_name for metric_name in MEMORY_PRESSURE_METRICS if summaries[metric_name].status == "available"
    ]
    if unavailable_status:
        return HostPerfScenarioSummary(
            name=analysis_scenario,
            status=unavailable_status,
            caveats=["perf major faults and vmstat major faults must be available and sufficiently covered"],
        )
    if not psi_metrics:
        psi_statuses = [summaries[name].status for name in MEMORY_PRESSURE_METRICS]
        status = "insufficient_data" if "insufficient_data" in psi_statuses else "metrics_unavailable"
        return HostPerfScenarioSummary(
            name=analysis_scenario,
            status=status,
            caveats=["at least one memory-PSI family is required to evaluate major-fault pressure"],
        )

    major_faults_by_cpu = points_by_metric[PERF_FAULT_METRICS[1]]
    vmstat_points = points_by_metric["node_vmstat_pgmajfault"]
    psi_points = [points_by_metric[name] for name in psi_metrics]
    valid_count = 0
    positive_count = 0
    coincident_count = 0
    supporting_signals: Set[str] = set()
    quality_failed = False
    for cpu, major_points in major_faults_by_cpu.items():
        timestamps = set(major_points).intersection(vmstat_points)
        for pressure_points in psi_points:
            timestamps.intersection_update(pressure_points)
        timestamps = sorted(timestamps)
        valid_count += len(timestamps)
        if _quality_status(len(timestamps), expected_samples, minimum_samples, minimum_coverage):
            quality_failed = True
        for timestamp in timestamps:
            values = {
                PERF_FAULT_METRICS[1]: major_points[timestamp],
                "node_vmstat_pgmajfault": vmstat_points[timestamp],
            }
            values.update({name: points_by_metric[name][timestamp] for name in psi_metrics})
            positive = {name for name, value in values.items() if value > 0}
            if positive:
                positive_count += 1
                supporting_signals.update(positive)
            if (
                values[PERF_FAULT_METRICS[1]] > 0
                and values["node_vmstat_pgmajfault"] > 0
                and any(values[name] > 0 for name in psi_metrics)
            ):
                coincident_count += 1

    expected_count = expected_samples * len(major_faults_by_cpu)
    coverage = min(1.0, valid_count / expected_count) if expected_count else 0.0
    if quality_failed or not valid_count:
        status = "insufficient_data"
    elif coincident_count:
        status = "evidence_coincident"
    elif positive_count:
        status = "partial_evidence"
    else:
        status = "no_evidence_observed"
    caveats = [
        "a coincident CPU-time sample is host evidence, not proof that page faults caused a stall",
        "CPU coverage is limited to returned major-fault CPU labels",
    ]
    if len(psi_metrics) < len(MEMORY_PRESSURE_METRICS):
        caveats.append("only available memory-PSI families were used")
    return HostPerfScenarioSummary(
        name=analysis_scenario,
        status=status,
        valid_sample_count=valid_count,
        expected_sample_count=expected_count,
        coverage=coverage,
        positive_sample_count=positive_count,
        coincident_sample_count=coincident_count,
        supporting_signals=sorted(supporting_signals),
        caveats=caveats,
    )


def analyze_perf_counters(
    identity: HostIdentity,
    series: Sequence[Mapping[str, Any]],
    window_start: datetime,
    window_end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float,
    minimum_samples: int,
    minimum_coverage: float,
    expected_samples: int,
    analysis_scenario: HostPerfAnalysisScenario,
    cpu_filter: Optional[str] = None,
) -> HostPerfReport:
    if analysis_scenario not in ("scheduler-pressure", "page-fault-pressure"):
        raise ValueError("analysis_scenario must be scheduler-pressure or page-fault-pressure")
    if not 0 <= percentile_value <= 100:
        raise ValueError("percentile must be between 0 and 100")
    if minimum_samples < 1 or not 0 <= minimum_coverage <= 1:
        raise ValueError("sample requirements must be positive and coverage must be between zero and one")
    if rate_window_seconds <= 0 or step_seconds <= 0 or expected_samples <= 0:
        raise ValueError("rate window, step, and expected sample count must be positive")
    if cpu_filter is not None and not cpu_filter.isdigit():
        raise ValueError("CPU filter must be a nonnegative logical CPU number")

    by_metric = _series_by_metric(series)
    metric_names = PERF_SCENARIO_METRICS[analysis_scenario]
    metrics = {}
    points_by_metric = {}
    for metric_name in metric_names:
        summary, points = _metric_summary(
            metric_name=metric_name,
            series=by_metric.get(metric_name, []),
            expected_samples=expected_samples,
            percentile_value=percentile_value,
            minimum_samples=minimum_samples,
            minimum_coverage=minimum_coverage,
        )
        metrics[metric_name] = summary
        points_by_metric[metric_name] = points
    scenario = _scenario_summary(
        analysis_scenario=analysis_scenario,
        summaries=metrics,
        points_by_metric=points_by_metric,
        expected_samples=expected_samples,
        minimum_samples=minimum_samples,
        minimum_coverage=minimum_coverage,
    )
    return HostPerfReport(
        analysis_scenario=analysis_scenario,
        identity=identity,
        window_start=window_start,
        window_end=window_end,
        step_seconds=step_seconds,
        rate_window_seconds=rate_window_seconds,
        percentile=percentile_value,
        minimum_samples=minimum_samples,
        minimum_coverage=minimum_coverage,
        cpu_filter=cpu_filter,
        metrics=metrics,
        scenario=scenario,
        caveats=[
            "node-exporter perf counters are system-wide per-CPU observations, not process or container attribution",
            "software event counts are corroborating evidence; same-time coincidence does not establish causality",
        ],
    )


def _trend_metric_summary(
    metric_name: str,
    baseline_series: Sequence[Mapping[str, Any]],
    comparison_series: Sequence[Mapping[str, Any]],
    baseline_expected_samples: int,
    comparison_expected_samples: int,
    percentile_value: float,
    minimum_samples: int,
    minimum_coverage: float,
) -> HostPerfTrendMetricSummary:
    baseline, baseline_points = _metric_summary(
        metric_name,
        baseline_series,
        baseline_expected_samples,
        percentile_value,
        minimum_samples,
        minimum_coverage,
    )
    comparison, comparison_points = _metric_summary(
        metric_name,
        comparison_series,
        comparison_expected_samples,
        percentile_value,
        minimum_samples,
        minimum_coverage,
    )
    if baseline.status == "missing" or comparison.status == "missing":
        status = "missing"
        common_cpus = []
    elif baseline.status == "ambiguous" or comparison.status == "ambiguous":
        status = "ambiguous"
        common_cpus = []
    else:
        common_cpus = sorted(set(baseline_points).intersection(comparison_points))
        if not common_cpus:
            status = "insufficient_data"
        elif baseline.status == "insufficient_data" or comparison.status == "insufficient_data":
            status = "insufficient_data"
        else:
            status = "available"

    caveats = []
    baseline_values = []
    comparison_values = []
    baseline_sample_count = 0
    comparison_sample_count = 0
    baseline_quality_failed = False
    comparison_quality_failed = False
    for cpu in common_cpus:
        baseline_cpu_points = baseline_points[cpu]
        comparison_cpu_points = comparison_points[cpu]
        baseline_sample_count += len(baseline_cpu_points)
        comparison_sample_count += len(comparison_cpu_points)
        baseline_values.extend(baseline_cpu_points.values())
        comparison_values.extend(comparison_cpu_points.values())
        if _quality_status(
            len(baseline_cpu_points),
            baseline_expected_samples,
            minimum_samples,
            minimum_coverage,
        ):
            baseline_quality_failed = True
        if _quality_status(
            len(comparison_cpu_points),
            comparison_expected_samples,
            minimum_samples,
            minimum_coverage,
        ):
            comparison_quality_failed = True

    if status == "available" and (baseline_quality_failed or comparison_quality_failed):
        status = "insufficient_data"
    if status == "available" and (
        set(baseline_points) != set(comparison_points)
        or len(common_cpus) != baseline.cpu_series_count
        or len(common_cpus) != comparison.cpu_series_count
    ):
        status = "partial"
        caveats.append("only CPU labels present in both windows were compared")

    baseline_expected = baseline_expected_samples * len(common_cpus)
    comparison_expected = comparison_expected_samples * len(common_cpus)
    baseline_coverage = min(1.0, baseline_sample_count / baseline_expected) if baseline_expected else 0.0
    comparison_coverage = min(1.0, comparison_sample_count / comparison_expected) if comparison_expected else 0.0
    baseline_rate = percentile(baseline_values, percentile_value) if baseline_values else None
    comparison_rate = percentile(comparison_values, percentile_value) if comparison_values else None
    delta_rate = comparison_rate - baseline_rate if baseline_rate is not None and comparison_rate is not None else None
    change_percent = (
        (delta_rate / baseline_rate) * 100.0
        if delta_rate is not None and baseline_rate is not None and baseline_rate > 0
        else None
    )
    if baseline_rate == 0:
        caveats.append("percent change is undefined because the baseline percentile is zero")
    return HostPerfTrendMetricSummary(
        metric_name=metric_name,
        unit=PERF_METRIC_UNITS[metric_name],
        status=status,
        common_cpu_series_count=len(common_cpus),
        baseline_sample_count=baseline_sample_count,
        baseline_expected_sample_count=baseline_expected,
        baseline_coverage=baseline_coverage,
        baseline_percentile_rate=baseline_rate,
        comparison_sample_count=comparison_sample_count,
        comparison_expected_sample_count=comparison_expected,
        comparison_coverage=comparison_coverage,
        comparison_percentile_rate=comparison_rate,
        delta_rate=delta_rate,
        change_percent=change_percent,
        invalid_sample_count=baseline.invalid_sample_count + comparison.invalid_sample_count,
        caveats=caveats,
    )


def analyze_perf_hardware_trend(
    identity: HostIdentity,
    baseline_series: Sequence[Mapping[str, Any]],
    comparison_series: Sequence[Mapping[str, Any]],
    baseline_start: datetime,
    baseline_end: datetime,
    comparison_start: datetime,
    comparison_end: datetime,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float,
    minimum_samples: int,
    minimum_coverage: float,
    baseline_expected_samples: int,
    comparison_expected_samples: int,
    cpu_filter: Optional[str] = None,
) -> HostPerfTrendReport:
    if not 0 <= percentile_value <= 100:
        raise ValueError("percentile must be between 0 and 100")
    if minimum_samples < 1 or not 0 <= minimum_coverage <= 1:
        raise ValueError("sample requirements must be positive and coverage must be between zero and one")
    if rate_window_seconds <= 0 or step_seconds <= 0:
        raise ValueError("rate window and step must be positive")
    if baseline_expected_samples <= 0 or comparison_expected_samples <= 0:
        raise ValueError("baseline and comparison windows must have positive sample counts")
    if cpu_filter is not None and not cpu_filter.isdigit():
        raise ValueError("CPU filter must be a nonnegative logical CPU number")

    baseline_by_metric = _series_by_metric(baseline_series)
    comparison_by_metric = _series_by_metric(comparison_series)
    metrics = {
        metric_name: _trend_metric_summary(
            metric_name=metric_name,
            baseline_series=baseline_by_metric.get(metric_name, []),
            comparison_series=comparison_by_metric.get(metric_name, []),
            baseline_expected_samples=baseline_expected_samples,
            comparison_expected_samples=comparison_expected_samples,
            percentile_value=percentile_value,
            minimum_samples=minimum_samples,
            minimum_coverage=minimum_coverage,
        )
        for metric_name in PERF_HARDWARE_METRICS
    }
    return HostPerfTrendReport(
        identity=identity,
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
        metrics=metrics,
        caveats=[
            "compare only matched workload phases on the same host and collector configuration",
            "hardware event rates are unscaled because node-exporter does not expose PMU time_enabled/time_running",
            "same-event deltas are descriptive trends, not efficiency scores or causal diagnoses",
            "no ratios between instructions, cache events, branches, or other events are calculated",
        ],
    )


def _collector_family_status(
    metric_name: str,
    series: Sequence[Mapping[str, Any]],
) -> HostPerfCollectorFamilyStatus:
    if not series:
        return HostPerfCollectorFamilyStatus(metric_name=metric_name, status="missing")
    cpus = []
    for item in series:
        labels = item.get("metric", {})
        cpu = labels.get("cpu") if isinstance(labels, dict) else None
        if not isinstance(cpu, str) or not cpu.isdigit():
            return HostPerfCollectorFamilyStatus(
                metric_name=metric_name,
                status="ambiguous",
                series_count=len(series),
                caveats=["perf family series do not have numeric cpu labels"],
            )
        cpus.append(cpu)
    if len(set(cpus)) != len(cpus):
        return HostPerfCollectorFamilyStatus(
            metric_name=metric_name,
            status="ambiguous",
            series_count=len(series),
            cpu_series_count=len(set(cpus)),
            caveats=["multiple series matched at least one CPU"],
        )
    return HostPerfCollectorFamilyStatus(
        metric_name=metric_name,
        status="available",
        series_count=len(series),
        cpu_series_count=len(set(cpus)),
    )


def analyze_perf_collector_status(
    identity: HostIdentity,
    series: Sequence[Mapping[str, Any]],
    checked_at: datetime,
) -> HostPerfCollectorStatusReport:
    by_source = {}
    for item in series:
        labels = item.get("metric", {})
        source_metric = labels.get("source_metric") if isinstance(labels, dict) else None
        if isinstance(source_metric, str):
            by_source.setdefault(source_metric, []).append(item)

    health_series = by_source.get(PERF_COLLECTOR_SUCCESS_METRIC, [])
    caveats = [
        "collector success is separate from event-family presence; inspect the family rows before relying on a scenario"
    ]
    status = "missing"
    success = None
    if not health_series:
        caveats.append("no perf collector-success series returned; the collector may be disabled or unavailable")
    elif len(health_series) != 1:
        status = "ambiguous"
        caveats.append("multiple collector-success series matched one target")
    else:
        value = health_series[0].get("value")
        if not isinstance(value, (list, tuple)) or len(value) != 2:
            status = "invalid"
            caveats.append("collector-success series has an invalid instant-query value")
        else:
            try:
                success_value = float(value[1])
            except (TypeError, ValueError):
                success_value = math.nan
            if not math.isfinite(success_value) or success_value not in (0.0, 1.0):
                status = "invalid"
                caveats.append("collector-success value must be exactly 0 or 1")
            else:
                success = success_value == 1.0
                status = "available" if success else "collector_failed"

    families = {
        metric_name: _collector_family_status(metric_name, by_source.get(metric_name, []))
        for metric_name in PERF_COUNTER_METRICS
    }
    return HostPerfCollectorStatusReport(
        identity=identity,
        checked_at=checked_at,
        status=status,
        success=success,
        families=families,
        caveats=caveats,
    )
