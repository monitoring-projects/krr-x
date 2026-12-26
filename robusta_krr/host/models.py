from datetime import datetime
from typing import Dict, List, Literal, Optional

import pydantic as pd

HostResultStatus = Literal[
    "ok",
    "ambiguous_target",
    "identity_conflict",
    "identity_missing",
    "target_not_found",
    "query_error",
    "error",
]

HostPerformanceAnalysisScenario = Literal["cpu_scheduling_delay", "memory_pressure_reclaim", "all"]
HostPerfAnalysisScenario = Literal["scheduler-pressure", "page-fault-pressure"]
HostPerfCollectorState = Literal["available", "collector_failed", "missing", "ambiguous", "invalid"]


class HostIdentity(pd.BaseModel):
    name: str
    kind: Literal["hostname", "ip"]
    source_label: str
    aliases: List[str] = pd.Field(default_factory=list)
    raw_labels: Dict[str, str] = pd.Field(default_factory=dict)


class HostTarget(pd.BaseModel):
    identity: HostIdentity
    labels: Dict[str, str]


class ResourceAssessment(pd.BaseModel):
    resource: Literal["cpu", "memory"]
    status: Literal["needs_capacity", "can_downsize", "meets_target", "observation_only", "insufficient_data"]
    current_capacity: Optional[float] = None
    required_capacity: Optional[float] = None
    recommended_capacity: Optional[float] = None
    additional_capacity: Optional[float] = None
    reducible_capacity: Optional[float] = None
    capacity_unit: str
    observed_percentile: Optional[float] = None
    observation_unit: str
    percentile: float
    target_utilization: Optional[float] = None
    sample_count: int = 0
    expected_sample_count: int = 0
    coverage: float = 0.0
    supporting_observations: Dict[str, float] = pd.Field(default_factory=dict)
    metrics: List[str] = pd.Field(default_factory=list)
    caveats: List[str] = pd.Field(default_factory=list)


class HostRecommendationReport(pd.BaseModel):
    schema_version: Literal["1.1"] = "1.1"
    resource_domain: Literal["linux_host"] = "linux_host"
    identity: HostIdentity
    window_start: datetime
    window_end: datetime
    step_seconds: int
    rate_window_seconds: int
    percentile: float
    cpu: ResourceAssessment
    memory: ResourceAssessment


class HostRecommendationResult(pd.BaseModel):
    host: str
    status: HostResultStatus
    identity: Optional[HostIdentity] = None
    raw_labels: List[Dict[str, str]] = pd.Field(default_factory=list)
    report: Optional[HostRecommendationReport] = None
    error: Optional[str] = None


class HostRecommendationBatch(pd.BaseModel):
    schema_version: Literal["1.1"] = "1.1"
    resource_domain: Literal["linux_host"] = "linux_host"
    inventory_series_count: int
    result_count: int
    results: List[HostRecommendationResult]


class HostSignalSummary(pd.BaseModel):
    metric_name: str
    unit: str
    status: Literal["available", "missing", "ambiguous", "insufficient_data"]
    sample_count: int = 0
    expected_sample_count: int = 0
    coverage: float = 0.0
    p50_rate: Optional[float] = None
    percentile_rate: Optional[float] = None
    max_rate: Optional[float] = None
    positive_interval_count: int = 0
    invalid_sample_count: int = 0
    caveats: List[str] = pd.Field(default_factory=list)


class HostPerformanceScenario(pd.BaseModel):
    name: Literal["cpu_scheduling_delay", "memory_pressure_reclaim"]
    status: Literal[
        "host_signals_coincident",
        "single_signal_observed",
        "no_host_signal_observed",
        "metrics_unavailable",
        "insufficient_data",
    ]
    valid_interval_count: int = 0
    expected_sample_count: int = 0
    coverage: float = 0.0
    positive_interval_count: int = 0
    coincident_interval_count: int = 0
    supporting_signals: List[str] = pd.Field(default_factory=list)
    caveats: List[str] = pd.Field(default_factory=list)


class HostPerformanceReport(pd.BaseModel):
    schema_version: Literal["1.1"] = "1.1"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["system_performance"] = "system_performance"
    analysis_scenario: HostPerformanceAnalysisScenario = "all"
    identity: HostIdentity
    window_start: datetime
    window_end: datetime
    step_seconds: int
    rate_window_seconds: int
    percentile: float
    minimum_samples: int
    minimum_coverage: float
    cpu_context: Optional[ResourceAssessment] = None
    memory_context: Optional[ResourceAssessment] = None
    signals: Dict[str, HostSignalSummary]
    scenarios: List[HostPerformanceScenario]
    caveats: List[str] = pd.Field(default_factory=list)


class HostPerformanceResult(pd.BaseModel):
    host: str
    status: HostResultStatus
    identity: Optional[HostIdentity] = None
    raw_labels: List[Dict[str, str]] = pd.Field(default_factory=list)
    report: Optional[HostPerformanceReport] = None
    error: Optional[str] = None


class HostPerformanceBatch(pd.BaseModel):
    schema_version: Literal["1.1"] = "1.1"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["system_performance"] = "system_performance"
    analysis_scenario: HostPerformanceAnalysisScenario = "all"
    inventory_series_count: int
    result_count: int
    window_start: datetime
    window_end: datetime
    step_seconds: int
    rate_window_seconds: int
    percentile: float
    minimum_samples: int
    minimum_coverage: float
    results: List[HostPerformanceResult]


class HostPerfMetricSummary(pd.BaseModel):
    metric_name: str
    unit: str
    status: Literal["available", "missing", "ambiguous", "insufficient_data"]
    series_count: int = 0
    cpu_series_count: int = 0
    sample_count: int = 0
    expected_sample_count: int = 0
    coverage: float = 0.0
    p50_rate: Optional[float] = None
    percentile_rate: Optional[float] = None
    max_rate: Optional[float] = None
    positive_sample_count: int = 0
    invalid_sample_count: int = 0
    caveats: List[str] = pd.Field(default_factory=list)


class HostPerfScenarioSummary(pd.BaseModel):
    name: HostPerfAnalysisScenario
    status: Literal[
        "evidence_coincident",
        "partial_evidence",
        "no_evidence_observed",
        "metrics_unavailable",
        "insufficient_data",
    ]
    valid_sample_count: int = 0
    expected_sample_count: int = 0
    coverage: float = 0.0
    positive_sample_count: int = 0
    coincident_sample_count: int = 0
    supporting_signals: List[str] = pd.Field(default_factory=list)
    caveats: List[str] = pd.Field(default_factory=list)


class HostPerfReport(pd.BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["node_exporter_perf_evidence"] = "node_exporter_perf_evidence"
    analysis_scenario: HostPerfAnalysisScenario
    identity: HostIdentity
    window_start: datetime
    window_end: datetime
    step_seconds: int
    rate_window_seconds: int
    percentile: float
    minimum_samples: int
    minimum_coverage: float
    cpu_filter: Optional[str] = None
    metrics: Dict[str, HostPerfMetricSummary]
    scenario: HostPerfScenarioSummary
    caveats: List[str] = pd.Field(default_factory=list)


class HostPerfResult(pd.BaseModel):
    host: str
    status: HostResultStatus
    identity: Optional[HostIdentity] = None
    raw_labels: List[Dict[str, str]] = pd.Field(default_factory=list)
    report: Optional[HostPerfReport] = None
    error: Optional[str] = None


class HostPerfBatch(pd.BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["node_exporter_perf_evidence"] = "node_exporter_perf_evidence"
    analysis_scenario: HostPerfAnalysisScenario
    inventory_series_count: int
    result_count: int
    window_start: datetime
    window_end: datetime
    step_seconds: int
    rate_window_seconds: int
    percentile: float
    minimum_samples: int
    minimum_coverage: float
    cpu_filter: Optional[str] = None
    results: List[HostPerfResult]


class HostPerfTrendMetricSummary(pd.BaseModel):
    metric_name: str
    unit: str
    status: Literal["available", "partial", "missing", "ambiguous", "insufficient_data"]
    common_cpu_series_count: int = 0
    baseline_sample_count: int = 0
    baseline_expected_sample_count: int = 0
    baseline_coverage: float = 0.0
    baseline_percentile_rate: Optional[float] = None
    comparison_sample_count: int = 0
    comparison_expected_sample_count: int = 0
    comparison_coverage: float = 0.0
    comparison_percentile_rate: Optional[float] = None
    delta_rate: Optional[float] = None
    change_percent: Optional[float] = None
    invalid_sample_count: int = 0
    caveats: List[str] = pd.Field(default_factory=list)


class HostPerfTrendReport(pd.BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["node_exporter_perf_hardware_trend"] = "node_exporter_perf_hardware_trend"
    identity: HostIdentity
    baseline_start: datetime
    baseline_end: datetime
    comparison_start: datetime
    comparison_end: datetime
    step_seconds: int
    rate_window_seconds: int
    percentile: float
    minimum_samples: int
    minimum_coverage: float
    cpu_filter: Optional[str] = None
    metrics: Dict[str, HostPerfTrendMetricSummary]
    caveats: List[str] = pd.Field(default_factory=list)


class HostPerfTrendResult(pd.BaseModel):
    host: str
    status: HostResultStatus
    identity: Optional[HostIdentity] = None
    raw_labels: List[Dict[str, str]] = pd.Field(default_factory=list)
    report: Optional[HostPerfTrendReport] = None
    error: Optional[str] = None


class HostPerfTrendBatch(pd.BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["node_exporter_perf_hardware_trend"] = "node_exporter_perf_hardware_trend"
    inventory_series_count: int
    result_count: int
    baseline_start: datetime
    baseline_end: datetime
    comparison_start: datetime
    comparison_end: datetime
    step_seconds: int
    rate_window_seconds: int
    percentile: float
    minimum_samples: int
    minimum_coverage: float
    cpu_filter: Optional[str] = None
    results: List[HostPerfTrendResult]


class HostPerfCollectorFamilyStatus(pd.BaseModel):
    metric_name: str
    status: Literal["available", "missing", "ambiguous"]
    series_count: int = 0
    cpu_series_count: int = 0
    caveats: List[str] = pd.Field(default_factory=list)


class HostPerfCollectorStatusReport(pd.BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["node_exporter_perf_collector_status"] = "node_exporter_perf_collector_status"
    identity: HostIdentity
    checked_at: datetime
    metric_name: Literal["node_scrape_collector_success"] = "node_scrape_collector_success"
    status: HostPerfCollectorState
    success: Optional[bool] = None
    families: Dict[str, HostPerfCollectorFamilyStatus] = pd.Field(default_factory=dict)
    caveats: List[str] = pd.Field(default_factory=list)


class HostPerfCollectorStatusResult(pd.BaseModel):
    host: str
    status: HostResultStatus
    identity: Optional[HostIdentity] = None
    raw_labels: List[Dict[str, str]] = pd.Field(default_factory=list)
    report: Optional[HostPerfCollectorStatusReport] = None
    error: Optional[str] = None


class HostPerfCollectorStatusBatch(pd.BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["node_exporter_perf_collector_status"] = "node_exporter_perf_collector_status"
    inventory_series_count: int
    result_count: int
    checked_at: datetime
    results: List[HostPerfCollectorStatusResult]
