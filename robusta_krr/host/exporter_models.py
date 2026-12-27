from datetime import datetime
from typing import Dict, List, Literal, Optional

import pydantic as pd

from .models import HostIdentity

ExporterName = Literal["pcp", "ebpf"]


class ExporterFamilyStatus(pd.BaseModel):
    metric_name: str
    status: Literal["available", "missing", "ambiguous"]
    series_count: int = 0
    caveats: List[str] = pd.Field(default_factory=list)


class HostExporterStatusReport(pd.BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["host_exporter_status"] = "host_exporter_status"
    exporter: ExporterName
    identity: Optional[HostIdentity] = None
    target_instance: str
    target_job: Optional[str] = None
    target_up: bool
    identity_status: Literal["resolved", "instance_fallback", "unmapped", "ambiguous"]
    checked_at: datetime
    status: Literal[
        "available",
        "partial",
        "target_down",
        "unmapped_host",
        "ambiguous_target",
        "family_missing",
    ]
    families: Dict[str, ExporterFamilyStatus] = pd.Field(default_factory=dict)
    configured_profiles: List[str] = pd.Field(default_factory=list)
    caveats: List[str] = pd.Field(default_factory=list)
    prometheus_infos: List[str] = pd.Field(default_factory=list)
    prometheus_warnings: List[str] = pd.Field(default_factory=list)


class HostExporterStatusResult(pd.BaseModel):
    host: str
    status: str
    identity: Optional[HostIdentity] = None
    raw_labels: Dict[str, str] = pd.Field(default_factory=dict)
    report: Optional[HostExporterStatusReport] = None
    error: Optional[str] = None


class HostExporterStatusBatch(pd.BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["host_exporter_status"] = "host_exporter_status"
    exporter: ExporterName
    inventory_series_count: int
    result_count: int
    checked_at: datetime
    results: List[HostExporterStatusResult]


class HostExporterSignalSummary(pd.BaseModel):
    name: str
    metric_name: str
    operation: str
    unit: str
    semantics_source: str
    status: Literal["available", "ambiguous", "insufficient_data", "no_observations"]
    labels: Dict[str, str] = pd.Field(default_factory=dict)
    sample_count: int = 0
    expected_sample_count: int = 0
    coverage: float = 0.0
    positive_interval_count: int = 0
    invalid_sample_count: int = 0
    p50: Optional[float] = None
    p95: Optional[float] = None
    maximum: Optional[float] = None
    baseline_sample_count: int = 0
    baseline_expected_sample_count: int = 0
    baseline_coverage: float = 0.0
    comparison_sample_count: int = 0
    comparison_expected_sample_count: int = 0
    comparison_coverage: float = 0.0
    baseline_p95: Optional[float] = None
    comparison_p95: Optional[float] = None
    delta_p95: Optional[float] = None
    change_percent: Optional[float] = None


class HostExporterScenarioSummary(pd.BaseModel):
    name: str
    status: Literal[
        "evidence_coincident",
        "activity_observed",
        "partial_evidence",
        "no_activity_observed",
        "metrics_unavailable",
        "insufficient_data",
    ]
    valid_sample_count: int = 0
    expected_sample_count: int = 0
    coverage: float = 0.0
    positive_interval_count: int = 0
    coincident_interval_count: int = 0
    supporting_signals: List[str] = pd.Field(default_factory=list)
    missing_signals: List[str] = pd.Field(default_factory=list)
    caveats: List[str] = pd.Field(default_factory=list)


class HostExporterReport(pd.BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["host_exporter_scenario"] = "host_exporter_scenario"
    exporter: ExporterName
    analysis_scenario: str
    identity: HostIdentity
    target_instance: str
    target_job: Optional[str] = None
    target_up: bool
    window_start: datetime
    window_end: datetime
    comparison_start: Optional[datetime] = None
    comparison_end: Optional[datetime] = None
    step_seconds: int
    rate_window_seconds: int
    quantile: Optional[float] = None
    minimum_samples: int
    minimum_coverage: float
    signals: List[HostExporterSignalSummary] = pd.Field(default_factory=list)
    scenario: HostExporterScenarioSummary
    caveats: List[str] = pd.Field(default_factory=list)
    prometheus_infos: List[str] = pd.Field(default_factory=list)
    prometheus_warnings: List[str] = pd.Field(default_factory=list)


class HostExporterResult(pd.BaseModel):
    host: str
    status: str
    identity: Optional[HostIdentity] = None
    raw_labels: Dict[str, str] = pd.Field(default_factory=dict)
    report: Optional[HostExporterReport] = None
    error: Optional[str] = None


class HostExporterBatch(pd.BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    resource_domain: Literal["linux_host"] = "linux_host"
    analysis_type: Literal["host_exporter_scenario"] = "host_exporter_scenario"
    exporter: ExporterName
    analysis_scenario: str
    inventory_series_count: int
    result_count: int
    window_start: datetime
    window_end: datetime
    comparison_start: Optional[datetime] = None
    comparison_end: Optional[datetime] = None
    step_seconds: int
    rate_window_seconds: int
    quantile: Optional[float] = None
    minimum_samples: int
    minimum_coverage: float
    results: List[HostExporterResult]
