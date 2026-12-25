import math
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .models import ResourceAssessment

CPU_METRICS = ["node_cpu_seconds_total"]
MEMORY_METRICS = ["node_memory_MemTotal_bytes", "node_memory_MemAvailable_bytes"]
CPU_MODES = ("idle", "iowait", "steal")
MEMORY_CAVEAT = "MemTotal minus MemAvailable is a host-capacity occupancy proxy, not process RSS or workload demand."


def percentile(values: Sequence[float], percentile_value: float) -> float:
    if not values:
        raise ValueError("percentile requires at least one value")
    if not 0 <= percentile_value <= 100:
        raise ValueError("percentile must be between 0 and 100")
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile_value / 100
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def expected_sample_count(start_seconds: float, end_seconds: float, step_seconds: int) -> int:
    if step_seconds <= 0 or end_seconds <= start_seconds:
        raise ValueError("step must be positive and end must be after start")
    return int(math.floor((end_seconds - start_seconds) / step_seconds)) + 1


def _series_points(series: Mapping[str, Any]) -> Dict[float, float]:
    points: Dict[float, float] = {}
    values = series.get("values", [])
    if not isinstance(values, list):
        return points
    for point in values:
        if not isinstance(point, (list, tuple)) or len(point) != 2:
            continue
        try:
            timestamp, value = float(point[0]), float(point[1])
        except (TypeError, ValueError):
            continue
        if math.isfinite(timestamp) and math.isfinite(value):
            points[timestamp] = value
    return points


def _quality_status(
    sample_count: int, expected_samples: int, minimum_samples: int, minimum_coverage: float
) -> Optional[str]:
    if expected_samples <= 0:
        return "the query window has no expected samples"
    coverage = sample_count / expected_samples
    if sample_count < minimum_samples:
        return "only {} complete samples; at least {} are required".format(sample_count, minimum_samples)
    if coverage < minimum_coverage:
        return "sample coverage {:.1%} is below the required {:.1%}".format(coverage, minimum_coverage)
    return None


def _validate_target_utilization(value: Optional[float]) -> None:
    if value is not None and not 0 < value <= 1:
        raise ValueError("target utilization must be greater than zero and at most one")


def _capacity_change(current_capacity: float, candidate_capacity: float) -> tuple[str, float, float]:
    additional_capacity = max(0.0, candidate_capacity - current_capacity)
    reducible_capacity = max(0.0, current_capacity - candidate_capacity)
    if additional_capacity > 0:
        status = "needs_capacity"
    elif reducible_capacity > 0:
        status = "can_downsize"
    else:
        status = "meets_target"
    return status, additional_capacity, reducible_capacity


def _topology_state(
    topology_series: Sequence[Mapping[str, Any]],
    expected_samples: int,
    minimum_samples: int,
    minimum_coverage: float,
) -> tuple[Optional[int], Optional[str], int, float]:
    if len(topology_series) != 1:
        return None, "logical CPU topology must resolve to exactly one series", 0, 0.0

    points = _series_points(topology_series[0])
    ordered_values = [points[timestamp] for timestamp in sorted(points)]
    sample_count = len(ordered_values)
    coverage = min(1.0, sample_count / expected_samples) if expected_samples > 0 else 0.0
    if any(value < 1 or not value.is_integer() for value in ordered_values):
        return None, "logical CPU count contains invalid values", sample_count, coverage

    quality_problem = _quality_status(sample_count, expected_samples, minimum_samples, minimum_coverage)
    latest_count = int(ordered_values[-1]) if ordered_values else None
    if quality_problem:
        return latest_count, quality_problem, sample_count, coverage
    if len(set(ordered_values)) != 1:
        return (
            latest_count,
            "logical CPU topology changed during the window; split the window before recommending",
            sample_count,
            coverage,
        )
    return latest_count, None, sample_count, coverage


def analyze_cpu(
    series: Sequence[Mapping[str, Any]],
    topology_series: Sequence[Mapping[str, Any]],
    expected_samples: int,
    target_utilization: Optional[float],
    percentile_value: float = 95,
    minimum_samples: int = 100,
    minimum_coverage: float = 0.8,
    mode_completeness_series: Optional[Sequence[Mapping[str, Any]]] = None,
) -> ResourceAssessment:
    _validate_target_utilization(target_utilization)
    if not 0 <= percentile_value <= 100:
        raise ValueError("percentile must be between 0 and 100")
    if minimum_samples < 1 or not 0 <= minimum_coverage <= 1:
        raise ValueError("sample requirements must be positive and coverage must be between zero and one")

    current_cores, topology_problem, topology_samples, topology_coverage = _topology_state(
        topology_series, expected_samples, minimum_samples, minimum_coverage
    )
    by_mode: Dict[str, Mapping[str, Any]] = {}
    duplicate_mode = False
    for item in series:
        metric_labels = item.get("metric", {})
        mode = metric_labels.get("mode") if isinstance(metric_labels, dict) else None
        if mode in CPU_MODES:
            if mode in by_mode:
                duplicate_mode = True
            by_mode[mode] = item

    mode_checks: Dict[tuple[str, str], Mapping[str, Any]] = {}
    duplicate_mode_check = False
    for item in mode_completeness_series or ():
        metric_labels = item.get("metric", {})
        mode = metric_labels.get("mode") if isinstance(metric_labels, dict) else None
        check = metric_labels.get("check") if isinstance(metric_labels, dict) else None
        if (
            not isinstance(mode, str)
            or mode not in CPU_MODES
            or not isinstance(check, str)
            or check not in ("cpu_count", "max_per_cpu_series")
        ):
            continue
        key = (mode, check)
        if key in mode_checks:
            duplicate_mode_check = True
        mode_checks[key] = item

    base = {
        "resource": "cpu",
        "current_capacity": float(current_cores) if current_cores is not None else None,
        "capacity_unit": "logical_cores",
        "observation_unit": "busy_core_equivalents",
        "percentile": percentile_value,
        "target_utilization": target_utilization,
        "expected_sample_count": expected_samples,
        "metrics": CPU_METRICS,
    }

    if current_cores is None:
        return ResourceAssessment(
            **base,
            status="insufficient_data",
            sample_count=topology_samples,
            coverage=topology_coverage,
            caveats=[topology_problem or "logical CPU count is missing or invalid"],
        )
    if topology_problem:
        return ResourceAssessment(
            **base,
            status="insufficient_data",
            sample_count=topology_samples,
            coverage=topology_coverage,
            caveats=[topology_problem],
        )
    if duplicate_mode or set(by_mode) != set(CPU_MODES):
        return ResourceAssessment(
            **base,
            status="insufficient_data",
            caveats=["CPU rate data must contain exactly one series for idle, iowait, and steal"],
        )
    required_mode_checks = {(mode, check) for mode in CPU_MODES for check in ("cpu_count", "max_per_cpu_series")}
    if duplicate_mode_check or set(mode_checks) != required_mode_checks:
        return ResourceAssessment(
            **base,
            status="insufficient_data",
            caveats=["CPU mode completeness data must contain one count and maximum-series check for every mode"],
        )

    points_by_mode = {mode: _series_points(by_mode[mode]) for mode in CPU_MODES}
    points_by_mode_check = {key: _series_points(item) for key, item in mode_checks.items()}
    common_timestamps = set.intersection(
        *(set(points) for points in [*points_by_mode.values(), *points_by_mode_check.values()])
    )
    busy_values: List[float] = []
    iowait_values: List[float] = []
    steal_values: List[float] = []

    for timestamp in sorted(common_timestamps):
        cpu_counts = [points_by_mode_check[(mode, "cpu_count")][timestamp] for mode in CPU_MODES]
        max_series = [points_by_mode_check[(mode, "max_per_cpu_series")][timestamp] for mode in CPU_MODES]
        if any(not value.is_integer() or int(value) != current_cores for value in cpu_counts):
            continue
        if any(not value.is_integer() or int(value) != 1 for value in max_series):
            continue
        idle = points_by_mode["idle"][timestamp]
        iowait = points_by_mode["iowait"][timestamp]
        steal = points_by_mode["steal"][timestamp]
        non_busy = idle + iowait + steal
        if min(idle, iowait, steal) < 0 or non_busy > current_cores + 0.05:
            continue
        busy_values.append(max(0.0, current_cores - non_busy))
        iowait_values.append(iowait)
        steal_values.append(steal)

    sample_count = len(busy_values)
    coverage = min(1.0, sample_count / expected_samples) if expected_samples > 0 else 0.0
    quality_problem = _quality_status(sample_count, expected_samples, minimum_samples, minimum_coverage)
    if quality_problem:
        return ResourceAssessment(
            **base,
            status="insufficient_data",
            sample_count=sample_count,
            coverage=coverage,
            caveats=[quality_problem],
        )

    busy_p = percentile(busy_values, percentile_value)
    supporting = {
        "iowait_core_equivalents_p95": percentile(iowait_values, 95),
        "steal_core_equivalents_p95": percentile(steal_values, 95),
    }
    if target_utilization is None:
        return ResourceAssessment(
            **base,
            status="observation_only",
            observed_percentile=busy_p,
            sample_count=sample_count,
            coverage=coverage,
            supporting_observations=supporting,
            caveats=["set --cpu-target-utilization to calculate a capacity candidate"],
        )

    required_cores = max(1, int(math.ceil(busy_p / target_utilization)))
    status, additional_cores, reducible_cores = _capacity_change(current_cores, required_cores)
    caveats = ["iowait and steal are reported separately and are excluded from busy core-equivalents"]
    if status == "can_downsize":
        caveats.append("validate workload peaks and service objectives before reducing CPU allocation")
    return ResourceAssessment(
        **base,
        status=status,
        required_capacity=float(required_cores),
        recommended_capacity=float(required_cores),
        additional_capacity=float(additional_cores),
        reducible_capacity=float(reducible_cores),
        observed_percentile=busy_p,
        sample_count=sample_count,
        coverage=coverage,
        supporting_observations=supporting,
        caveats=caveats,
    )


def analyze_memory(
    total_series: Sequence[Mapping[str, Any]],
    available_series: Sequence[Mapping[str, Any]],
    expected_samples: int,
    target_utilization: Optional[float],
    percentile_value: float = 95,
    minimum_samples: int = 100,
    minimum_coverage: float = 0.8,
) -> ResourceAssessment:
    _validate_target_utilization(target_utilization)
    if not 0 <= percentile_value <= 100:
        raise ValueError("percentile must be between 0 and 100")
    if minimum_samples < 1 or not 0 <= minimum_coverage <= 1:
        raise ValueError("sample requirements must be positive and coverage must be between zero and one")

    base = {
        "resource": "memory",
        "capacity_unit": "bytes",
        "observation_unit": "nonavailable_bytes",
        "percentile": percentile_value,
        "target_utilization": target_utilization,
        "expected_sample_count": expected_samples,
        "metrics": MEMORY_METRICS,
    }
    if len(total_series) != 1 or len(available_series) != 1:
        return ResourceAssessment(
            **base,
            status="insufficient_data",
            caveats=["memory metrics must resolve to exactly one target series each"],
        )

    total_points = _series_points(total_series[0])
    available_points = _series_points(available_series[0])
    common_timestamps = sorted(set(total_points).intersection(available_points))
    if not common_timestamps:
        return ResourceAssessment(
            **base,
            status="insufficient_data",
            caveats=["MemTotal and MemAvailable have no overlapping samples"],
        )

    totals = [total_points[timestamp] for timestamp in common_timestamps]
    if min(totals) <= 0 or max(totals) - min(totals) > 1:
        return ResourceAssessment(
            **base,
            status="insufficient_data",
            current_capacity=totals[-1] if totals else None,
            sample_count=len(common_timestamps),
            coverage=min(1.0, len(common_timestamps) / expected_samples) if expected_samples else 0.0,
            caveats=["MemTotal changed during the window; split the window before recommending capacity"],
        )

    current_capacity = totals[-1]
    nonavailable_values: List[float] = []
    available_values: List[float] = []
    for timestamp in common_timestamps:
        available = available_points[timestamp]
        total = total_points[timestamp]
        if 0 <= available <= total:
            nonavailable_values.append(total - available)
            available_values.append(available)

    sample_count = len(nonavailable_values)
    coverage = min(1.0, sample_count / expected_samples) if expected_samples > 0 else 0.0
    quality_problem = _quality_status(sample_count, expected_samples, minimum_samples, minimum_coverage)
    if quality_problem:
        return ResourceAssessment(
            **base,
            status="insufficient_data",
            current_capacity=current_capacity,
            sample_count=sample_count,
            coverage=coverage,
            caveats=[quality_problem, MEMORY_CAVEAT],
        )

    observed = percentile(nonavailable_values, percentile_value)
    supporting = {
        "available_bytes_p05": percentile(available_values, 5),
        "available_ratio_p05": percentile(available_values, 5) / current_capacity,
    }
    caveats = [MEMORY_CAVEAT, "confirm capacity findings with memory pressure or workload-scope evidence"]
    if target_utilization is None:
        return ResourceAssessment(
            **base,
            status="observation_only",
            current_capacity=current_capacity,
            observed_percentile=observed,
            sample_count=sample_count,
            coverage=coverage,
            supporting_observations=supporting,
            caveats=caveats + ["set --memory-target-utilization to calculate a capacity candidate"],
        )

    if observed <= 0:
        return ResourceAssessment(
            **base,
            status="observation_only",
            current_capacity=current_capacity,
            observed_percentile=observed,
            sample_count=sample_count,
            coverage=coverage,
            supporting_observations=supporting,
            caveats=caveats
            + ["the selected memory occupancy percentile is zero; no positive capacity candidate is available"],
        )

    required_capacity = float(int(math.ceil(observed / target_utilization)))
    status, additional_capacity, reducible_capacity = _capacity_change(current_capacity, required_capacity)
    if status == "can_downsize":
        caveats.append("validate pressure and workload demand before reducing memory allocation")
    return ResourceAssessment(
        **base,
        status=status,
        current_capacity=current_capacity,
        required_capacity=required_capacity,
        recommended_capacity=required_capacity,
        additional_capacity=additional_capacity,
        reducible_capacity=reducible_capacity,
        observed_percentile=observed,
        sample_count=sample_count,
        coverage=coverage,
        supporting_observations=supporting,
        caveats=caveats,
    )
