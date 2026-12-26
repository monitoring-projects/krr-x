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

PERF_HARDWARE_METRICS = (
    "node_perf_instructions_total",
    "node_perf_cache_refs_total",
    "node_perf_cache_misses_total",
    "node_perf_branch_instructions_total",
    "node_perf_branch_misses_total",
)
PERF_SCHEDULER_METRICS = (
    "node_perf_context_switches_total",
    "node_perf_cpu_migrations_total",
)
PERF_FAULT_METRICS = (
    "node_perf_minor_faults_total",
    "node_perf_major_faults_total",
)

PERF_METRIC_UNITS = {
    **{
        metric_name: "events_per_second_per_cpu"
        for metric_name in (*PERF_HARDWARE_METRICS, *PERF_SCHEDULER_METRICS, *PERF_FAULT_METRICS)
    },
    SCHEDSTAT_WAITING_METRIC: "cpu_seconds_per_second",
    CPU_PRESSURE_METRIC: "seconds_per_second",
    MEMORY_PRESSURE_METRICS[0]: "seconds_per_second",
    MEMORY_PRESSURE_METRICS[1]: "seconds_per_second",
    "node_vmstat_pgmajfault": "faults_per_second",
}

PERF_SCENARIO_METRICS = {
    "scheduler-pressure": (
        *PERF_SCHEDULER_METRICS,
        SCHEDSTAT_WAITING_METRIC,
        CPU_PRESSURE_METRIC,
    ),
    "page-fault-pressure": (
        *PERF_FAULT_METRICS,
        "node_vmstat_pgmajfault",
        *MEMORY_PRESSURE_METRICS,
    ),
    "hardware-trend": PERF_HARDWARE_METRICS,
}

PERF_PER_CPU_METRICS = frozenset(
    (*PERF_HARDWARE_METRICS, *PERF_SCHEDULER_METRICS, *PERF_FAULT_METRICS, SCHEDSTAT_WAITING_METRIC)
)
PERF_COUNTER_METRICS = (*PERF_HARDWARE_METRICS, *PERF_SCHEDULER_METRICS, *PERF_FAULT_METRICS)
PERF_REQUIRED_COUNTER_METRICS = (*PERF_SCHEDULER_METRICS, *PERF_FAULT_METRICS)
PERF_COLLECTOR_SUCCESS_METRIC = "node_scrape_collector_success"
