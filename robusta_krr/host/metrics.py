SCHEDSTAT_WAITING_METRIC = "node_schedstat_waiting_seconds_total"

CPU_PRESSURE_METRIC = "node_pressure_cpu_waiting_seconds_total"
MEMORY_PRESSURE_METRICS = (
    "node_pressure_memory_waiting_seconds_total",
    "node_pressure_memory_stalled_seconds_total",
)

VMSTAT_METRIC_UNITS = {
    "node_vmstat_pgscan_direct": "pages_per_second",
    "node_vmstat_pgsteal_direct": "pages_per_second",
    "node_vmstat_pgmajfault": "faults_per_second",
    "node_vmstat_pswpin": "pages_per_second",
    "node_vmstat_pswpout": "pages_per_second",
    "node_vmstat_oom_kill": "events_per_second",
}

FAMILY_METRIC_UNITS = {
    CPU_PRESSURE_METRIC: "seconds_per_second",
    MEMORY_PRESSURE_METRICS[0]: "seconds_per_second",
    MEMORY_PRESSURE_METRICS[1]: "seconds_per_second",
    **VMSTAT_METRIC_UNITS,
}

PERFORMANCE_METRIC_UNITS = {
    SCHEDSTAT_WAITING_METRIC: "cpu_seconds_per_second",
    **FAMILY_METRIC_UNITS,
}
