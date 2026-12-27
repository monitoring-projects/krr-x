from dataclasses import dataclass
from typing import Dict, Literal, Tuple

MetricOperation = Literal["gauge", "counter_rate", "histogram_quantile", "histogram_event_rate"]


@dataclass(frozen=True)
class SignalDefinition:
    name: str
    metric_name: str
    operation: MetricOperation
    unit: str
    semantics_source: str
    dimensions: Tuple[str, ...] = ()
    description: str = ""


PCP_IO_SIGNALS: Dict[str, SignalDefinition] = {
    "io_psi_some_10s": SignalDefinition(
        name="io_psi_some_10s",
        metric_name="kernel_all_pressure_io_some_avg",
        operation="gauge",
        unit="unspecified_gauge_units",
        semantics_source="prometheus_metadata",
        description="Short PCP I/O PSI some average; preserve the raw value.",
    ),
    "io_psi_some_5m": SignalDefinition(
        name="io_psi_some_5m",
        metric_name="kernel_all_pressure_io_some_avg",
        operation="gauge",
        unit="unspecified_gauge_units",
        semantics_source="prometheus_metadata",
        description="Five-minute PCP I/O PSI some average; preserve the raw value.",
    ),
    "disk_queue_rate": SignalDefinition(
        name="disk_queue_rate",
        metric_name="disk_dev_aveq",
        operation="counter_rate",
        unit="unspecified_counter_units_per_second",
        semantics_source="prometheus_metadata",
        dimensions=("device_name",),
        description="Reset-safe rate of the PCP disk average-queue counter.",
    ),
    "disk_read_rate": SignalDefinition(
        name="disk_read_rate",
        metric_name="disk_dev_read_bytes",
        operation="counter_rate",
        unit="unspecified_counter_units_per_second",
        semantics_source="prometheus_metadata",
        dimensions=("device_name",),
        description="Reset-safe rate of the PCP disk read-byte counter.",
    ),
    "disk_write_rate": SignalDefinition(
        name="disk_write_rate",
        metric_name="disk_dev_write_bytes",
        operation="counter_rate",
        unit="unspecified_counter_units_per_second",
        semantics_source="prometheus_metadata",
        dimensions=("device_name",),
        description="Reset-safe rate of the PCP disk write-byte counter.",
    ),
    "disk_inflight": SignalDefinition(
        name="disk_inflight",
        metric_name="disk_dev_inflight",
        operation="gauge",
        unit="unspecified_gauge_units",
        semantics_source="prometheus_metadata",
        dimensions=("device_name",),
        description="Current PCP disk in-flight gauge.",
    ),
}

PCP_STATUS_METRICS = (
    "kernel_all_pressure_io_some_avg",
    "kernel_all_pressure_io_full_avg",
    "disk_dev_aveq",
    "disk_dev_read_bytes",
    "disk_dev_write_bytes",
    "disk_dev_inflight",
)


@dataclass(frozen=True)
class HistogramDefinition:
    scenario: str
    source_family: str
    dimensions: Tuple[str, ...]
    quantile_signal: str
    event_rate_signal: str
    quantile_unit: str
    description: str


EBPF_HISTOGRAM_SCENARIOS: Dict[str, HistogramDefinition] = {
    "block-io-latency": HistogramDefinition(
        scenario="block-io-latency",
        source_family="ebpf_exporter_bio_latency_seconds",
        dimensions=("device", "operation"),
        quantile_signal="block_io_p95",
        event_rate_signal="block_io_events_per_second",
        quantile_unit="seconds",
        description="Request-issue to block-I/O completion latency, by device and operation.",
    ),
    "reclaim-latency": HistogramDefinition(
        scenario="reclaim-latency",
        source_family="ebpf_exporter_shrink_node_latency_seconds",
        dimensions=(),
        quantile_signal="shrink_node_p95",
        event_rate_signal="shrink_node_calls_per_second",
        quantile_unit="seconds",
        description="Kernel shrink_node call duration; not process-attributed reclaim stall time.",
    ),
    "cephfs-latency": HistogramDefinition(
        scenario="cephfs-latency",
        source_family="ebpf_exporter_cephfs_latency_seconds",
        dimensions=("operation",),
        quantile_signal="cephfs_p95",
        event_rate_signal="cephfs_operations_per_second",
        quantile_unit="seconds",
        description="Latency at the instrumented CephFS kernel operation boundary.",
    ),
    "tcp-listener-pressure": HistogramDefinition(
        scenario="tcp-listener-pressure",
        source_family="",
        dimensions=(),
        quantile_signal="",
        event_rate_signal="",
        quantile_unit="",
        description="Accept-queue wait and observed SYN-backlog size distributions.",
    ),
}

EBPF_ACCEPT_HISTOGRAM = HistogramDefinition(
    scenario="tcp-listener-pressure",
    source_family="ebpf_exporter_accept_latency_seconds",
    dimensions=("port",),
    quantile_signal="accept_queue_wait_p95",
    event_rate_signal="accept_queue_samples_per_second",
    quantile_unit="seconds",
    description="Time sockets wait in the accept queue, by listening port.",
)

EBPF_SYN_BACKLOG_HISTOGRAM = HistogramDefinition(
    scenario="tcp-listener-pressure",
    source_family="ebpf_exporter_tcp_syn_backlog",
    dimensions=(),
    quantile_signal="syn_backlog_p95",
    event_rate_signal="syn_backlog_samples_per_second",
    quantile_unit="backlog_entries",
    description="Observed TCP SYN backlog size distribution, not retransmissions.",
)

EBPF_LLC_SIGNALS: Dict[str, SignalDefinition] = {
    "llc_references_per_cpu": SignalDefinition(
        name="llc_references_per_cpu",
        metric_name="ebpf_exporter_llc_references_total",
        operation="counter_rate",
        unit="events_per_second_per_cpu",
        semantics_source="exporter_source",
        dimensions=("cpu",),
        description="Source-verified raw LLC reference event rate by CPU.",
    ),
    "llc_misses_per_cpu": SignalDefinition(
        name="llc_misses_per_cpu",
        metric_name="ebpf_exporter_llc_misses_total",
        operation="counter_rate",
        unit="events_per_second_per_cpu",
        semantics_source="exporter_source",
        dimensions=("cpu",),
        description="Source-verified raw LLC miss event rate by CPU.",
    ),
}

EBPF_STATUS_METRICS = (
    "ebpf_exporter_bio_latency_seconds_bucket",
    "ebpf_exporter_bio_latency_seconds_count",
    "ebpf_exporter_bio_latency_seconds_sum",
    "ebpf_exporter_shrink_node_latency_seconds_bucket",
    "ebpf_exporter_shrink_node_latency_seconds_count",
    "ebpf_exporter_shrink_node_latency_seconds_sum",
    "ebpf_exporter_cephfs_latency_seconds_bucket",
    "ebpf_exporter_cephfs_latency_seconds_count",
    "ebpf_exporter_cephfs_latency_seconds_sum",
    "ebpf_exporter_accept_latency_seconds_bucket",
    "ebpf_exporter_accept_latency_seconds_count",
    "ebpf_exporter_accept_latency_seconds_sum",
    "ebpf_exporter_tcp_syn_backlog_bucket",
    "ebpf_exporter_tcp_syn_backlog_count",
    "ebpf_exporter_tcp_syn_backlog_sum",
    "ebpf_exporter_tcp_window_clamps_total",
    "ebpf_exporter_llc_references_total",
    "ebpf_exporter_llc_misses_total",
    "ebpf_exporter_enabled_configs",
    "ebpf_exporter_ebpf_program_attached",
    "ebpf_exporter_ebpf_program_info",
)

EBPF_HISTOGRAM_FAMILIES = tuple(
    sorted(
        {
            "{}_{}".format(definition.source_family, suffix)
            for definition in (
                *EBPF_HISTOGRAM_SCENARIOS.values(),
                EBPF_ACCEPT_HISTOGRAM,
                EBPF_SYN_BACKLOG_HISTOGRAM,
            )
            if definition.source_family
            for suffix in ("bucket", "count", "sum")
        }
    )
)

EXPORTER_STATUS_METRICS = {
    "pcp": PCP_STATUS_METRICS,
    "ebpf": EBPF_STATUS_METRICS,
}


def ebpf_signal_definitions(scenario: str) -> Dict[str, SignalDefinition]:
    if scenario == "llc-trend":
        return dict(EBPF_LLC_SIGNALS)

    if scenario == "tcp-listener-pressure":
        histogram_definitions = (EBPF_ACCEPT_HISTOGRAM, EBPF_SYN_BACKLOG_HISTOGRAM)
    else:
        histogram = EBPF_HISTOGRAM_SCENARIOS.get(scenario)
        if histogram is None or not histogram.source_family:
            raise ValueError("unsupported eBPF scenario: {}".format(scenario))
        histogram_definitions = (histogram,)

    definitions: Dict[str, SignalDefinition] = {}
    for histogram in histogram_definitions:
        definitions[histogram.quantile_signal] = SignalDefinition(
            name=histogram.quantile_signal,
            metric_name="{}_bucket".format(histogram.source_family),
            operation="histogram_quantile",
            unit=histogram.quantile_unit,
            semantics_source="prometheus_metadata_and_exporter_source_for_bucket_scale",
            dimensions=histogram.dimensions,
            description=histogram.description,
        )
        definitions[histogram.event_rate_signal] = SignalDefinition(
            name=histogram.event_rate_signal,
            metric_name="{}_count".format(histogram.source_family),
            operation="histogram_event_rate",
            unit="events_per_second",
            semantics_source="prometheus_metadata",
            dimensions=histogram.dimensions,
            description=histogram.description,
        )
    return definitions
