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
