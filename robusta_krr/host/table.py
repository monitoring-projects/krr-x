from typing import Optional, Tuple

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .metrics import (
    CPU_PRESSURE_METRIC,
    MEMORY_PRESSURE_METRICS,
    SCHEDSTAT_WAITING_METRIC,
)
from .models import (
    HostPerformanceBatch,
    HostPerformanceReport,
    HostPerformanceResult,
    HostRecommendationBatch,
    HostRecommendationResult,
    ResourceAssessment,
)

GIB = 1024**3


def _format_capacity(value: Optional[float], unit: str) -> str:
    if value is None:
        return "n/a"
    if unit == "logical_cores":
        return "{:.2f} cores".format(value)
    if unit == "bytes":
        return "{:.2f} GiB".format(value / GIB)
    return "{} {}".format(value, unit)


def _format_observed_pair(assessment: ResourceAssessment) -> str:
    observed = assessment.observed_percentile
    if observed is None:
        return "n/a"
    capacity = assessment.current_capacity
    if assessment.capacity_unit == "logical_cores":
        value = "{:.2f}".format(observed)
        total = "n/a" if capacity is None else "{:.2f}".format(capacity)
        return "{} / {} cores".format(value, total)
    if assessment.capacity_unit == "bytes":
        value = "{:.2f}".format(observed / GIB)
        total = "n/a" if capacity is None else "{:.2f}".format(capacity / GIB)
        return "{} / {} GiB".format(value, total)
    return _format_capacity(observed, assessment.capacity_unit)


def _format_data_status(result: HostRecommendationResult, resource: str) -> str:
    if result.report is None:
        return result.status
    assessment = getattr(result.report, resource)
    return "{} ({:.1%})".format(assessment.status, assessment.coverage)


def _analysis_window_caption(batch: HostRecommendationBatch) -> str:
    for result in batch.results:
        report = result.report
        if report is None:
            continue
        duration_seconds = int((report.window_end - report.window_start).total_seconds())
        if duration_seconds % 86400 == 0:
            window = "{}d".format(duration_seconds // 86400)
        else:
            window = "{}s".format(duration_seconds)
        return "window={}; step={}s; cpu_rate={}s".format(window, report.step_seconds, report.rate_window_seconds)
    return ""


def host_recommendation_table(batch: HostRecommendationBatch) -> Table:
    """Build a Rich table for Linux hosts without adapting Kubernetes result models."""
    caption = "{} inventory series; {} host rows".format(batch.inventory_series_count, batch.result_count)
    window_caption = _analysis_window_caption(batch)
    if window_caption:
        caption = "{}; {}".format(caption, window_caption)
    table = Table(
        show_header=True,
        header_style="bold magenta",
        title="\nLinux Host CPU and Memory Recommendations\n",
        title_justify="left",
        title_style="",
        caption=caption,
    )
    table.add_column("Number", justify="right", no_wrap=True)
    table.add_column("Host", style="cyan")
    table.add_column("CPU p95 / capacity", justify="right")
    table.add_column("CPU recommended", justify="right")
    table.add_column("CPU status / coverage")
    table.add_column("Memory p95 / total", justify="right")
    table.add_column("Memory recommended", justify="right")
    table.add_column("Memory status / coverage")
    table.add_column("Issue")

    for index, result in enumerate(batch.results, 1):
        cpu_pair = "n/a"
        cpu_recommended = "n/a"
        memory_pair = "n/a"
        memory_recommended = "n/a"
        if result.report is not None:
            cpu_pair = _format_observed_pair(result.report.cpu)
            cpu_recommended = _format_capacity(result.report.cpu.recommended_capacity, result.report.cpu.capacity_unit)
            memory_pair = _format_observed_pair(result.report.memory)
            memory_recommended = _format_capacity(
                result.report.memory.recommended_capacity, result.report.memory.capacity_unit
            )

        table.add_row(
            str(index),
            escape(result.host),
            cpu_pair,
            cpu_recommended,
            _format_data_status(result, "cpu"),
            memory_pair,
            memory_recommended,
            _format_data_status(result, "memory"),
            escape(result.error or ""),
        )
    return table


def print_host_recommendation_table(batch: HostRecommendationBatch) -> None:
    Console().print(host_recommendation_table(batch))


def _format_signal_rate(
    report: HostPerformanceReport,
    metric_name: str,
    multiplier: float = 1.0,
    suffix: str = "/s",
) -> str:
    signal = report.signals.get(metric_name)
    if signal is None:
        return "not reported"
    if signal.status != "available":
        return signal.status
    if signal.percentile_rate is None:
        return "n/a"
    return "{:.3g}{} (+{}/{})".format(
        signal.percentile_rate * multiplier,
        suffix,
        signal.positive_interval_count,
        signal.sample_count,
    )


def _format_cpu_context(report: HostPerformanceReport) -> str:
    assessment = report.cpu_context
    if assessment is None:
        return "n/a"
    observed = assessment.observed_percentile
    capacity = assessment.current_capacity
    if observed is None or capacity is None:
        return "n/a"
    utilization = "n/a" if capacity <= 0 else "{:.1f}%".format(observed / capacity * 100)
    return "{:.2f}/{:.0f} cores ({})".format(observed, capacity, utilization)


def _format_memory_available(report: HostPerformanceReport) -> str:
    memory = report.memory_context
    if memory is None:
        return "n/a"
    available_ratio = memory.supporting_observations.get("available_ratio_p05")
    available_bytes = memory.supporting_observations.get("available_bytes_p05")
    capacity = memory.current_capacity
    if available_ratio is None:
        return "n/a"
    if available_bytes is None or capacity is None:
        return "{:.1f}%".format(available_ratio * 100)
    return "{:.1f}% ({:.1f}/{:.1f} GiB)".format(
        available_ratio * 100,
        available_bytes / GIB,
        capacity / GIB,
    )


def _format_scenario(report: HostPerformanceReport, name: str) -> str:
    scenario = next((item for item in report.scenarios if item.name == name), None)
    if scenario is None:
        return "not reported"
    return "{} ({}/{})".format(
        scenario.status,
        scenario.coincident_interval_count,
        scenario.valid_interval_count,
    )


def _format_signal_gaps(report: HostPerformanceReport) -> str:
    gaps = [
        "{}:{}".format(name[5:] if name.startswith("node_") else name, signal.status)
        for name, signal in sorted(report.signals.items())
        if signal.status != "available"
    ]
    return ", ".join(gaps) if gaps else "none"


def _format_target_issue(result: HostPerformanceResult) -> str:
    if result.status == "ok":
        return ""
    if result.error:
        return "{}: {}".format(result.status, result.error)
    return result.status


def _performance_caption(batch: HostPerformanceBatch) -> str:
    duration_seconds = int((batch.window_end - batch.window_start).total_seconds())
    if duration_seconds % 86400 == 0:
        window = "{}d".format(duration_seconds // 86400)
    else:
        window = "{}s".format(duration_seconds)
    return (
        "{} inventory series; {} host rows; window={}; step={}s; rate={}s; p{}"
    ).format(
        batch.inventory_series_count,
        batch.result_count,
        window,
        batch.step_seconds,
        batch.rate_window_seconds,
        batch.percentile,
    )


def _format_scenario_coverage(report: HostPerformanceReport) -> str:
    if not report.scenarios:
        return "n/a"
    scenario = report.scenarios[0]
    return "{:.1%} ({}/{})".format(
        scenario.coverage,
        scenario.valid_interval_count,
        scenario.expected_sample_count,
    )


def _focused_performance_table(batch: HostPerformanceBatch) -> Table:
    cpu_scenario = batch.analysis_scenario == "cpu_scheduling_delay"
    title = "Linux Host CPU Scheduling Analysis" if cpu_scenario else "Linux Host Memory Pressure Analysis"
    table = Table(
        show_header=True,
        header_style="bold cyan",
        title="\n{}\n".format(title),
        title_justify="left",
        title_style="",
        caption="{}; rates are p{}; +N/M denotes positive intervals, not event totals.".format(
            _performance_caption(batch),
            batch.percentile,
        ),
    )
    table.add_column("Host", style="cyan")
    if cpu_scenario:
        table.add_column("CPU busy p95 / capacity")
        table.add_column("CPU PSI wait p95")
        table.add_column("Scheduler wait p95")
    else:
        table.add_column("Memory available p05")
        table.add_column("Memory PSI wait / stall p95")
        table.add_column("Reclaim / fault p95")
        table.add_column("Swap / OOM p95")
    table.add_column("Scenario")
    table.add_column("Coverage")
    table.add_column("Gaps / issue")

    for result in batch.results:
        report = result.report
        issue = _format_target_issue(result)
        if report is None:
            values = ["n/a"] * (3 if cpu_scenario else 4)
            table.add_row(
                escape(result.host),
                *values,
                "n/a",
                "n/a",
                escape(issue),
            )
            continue

        gaps = _format_signal_gaps(report)
        if issue:
            gaps = "{}; {}".format(gaps, issue) if gaps != "none" else issue
        common = [_format_scenario(report, report.scenarios[0].name), _format_scenario_coverage(report), escape(gaps)]
        if cpu_scenario:
            table.add_row(
                escape(result.host),
                _format_cpu_context(report),
                _format_signal_rate(report, CPU_PRESSURE_METRIC, multiplier=100, suffix="%"),
                _format_signal_rate(report, SCHEDSTAT_WAITING_METRIC, suffix=" core-eq"),
                *common,
            )
        else:
            swap = "{}/{}".format(
                _format_signal_rate(report, "node_vmstat_pswpin"),
                _format_signal_rate(report, "node_vmstat_pswpout"),
            )
            reclaim_and_fault = "scan={}; steal={}; fault={}".format(
                _format_signal_rate(report, "node_vmstat_pgscan_direct"),
                _format_signal_rate(report, "node_vmstat_pgsteal_direct"),
                _format_signal_rate(report, "node_vmstat_pgmajfault"),
            )
            swap_and_oom = "{}; OOM={}".format(
                swap,
                _format_signal_rate(report, "node_vmstat_oom_kill"),
            )
            memory_psi = "{}/{}".format(
                _format_signal_rate(report, MEMORY_PRESSURE_METRICS[0], multiplier=100, suffix="%"),
                _format_signal_rate(report, MEMORY_PRESSURE_METRICS[1], multiplier=100, suffix="%"),
            )
            table.add_row(
                escape(result.host),
                _format_memory_available(report),
                memory_psi,
                reclaim_and_fault,
                swap_and_oom,
                *common,
            )
    return table


def host_performance_tables(batch: HostPerformanceBatch) -> Tuple[Table, Optional[Table]]:
    """Build one focused table or the broader context and evidence tables."""
    if batch.analysis_scenario != "all":
        return _focused_performance_table(batch), None

    summary = Table(
        show_header=True,
        header_style="bold cyan",
        title="\nLinux Host System Performance Analysis\n",
        title_justify="left",
        title_style="",
        caption=_performance_caption(batch),
    )
    summary.add_column("Number", justify="right", no_wrap=True)
    summary.add_column("Host", style="cyan")
    summary.add_column("CPU busy p95 / capacity")
    summary.add_column("CPU PSI wait p95")
    summary.add_column("Scheduler wait p95")
    summary.add_column("Memory available p05")
    summary.add_column("Memory PSI wait / stall p95")

    evidence = Table(
        show_header=True,
        header_style="bold cyan",
        title="Pressure and Kernel Event Evidence",
        title_justify="left",
        title_style="",
        caption="Rates are p{}; +N/M denotes positive intervals, not event totals.".format(batch.percentile),
    )
    evidence.add_column("Host", style="cyan")
    evidence.add_column("CPU signal overlap")
    evidence.add_column("Memory signal overlap")
    evidence.add_column("Major faults p95")
    evidence.add_column("Swap in / out p95")
    evidence.add_column("OOM kills p95")
    evidence.add_column("CPU / memory coverage")
    evidence.add_column("Data gaps / target issue")

    for index, result in enumerate(batch.results, 1):
        report = result.report
        if report is None:
            summary.add_row(
                str(index),
                escape(result.host),
                "n/a",
                "n/a",
                "n/a",
                "n/a",
                "n/a",
            )
            evidence.add_row(
                escape(result.host),
                "n/a",
                "n/a",
                "n/a",
                "n/a",
                "n/a",
                "n/a",
                escape(_format_target_issue(result)),
            )
            continue

        cpu_psi = _format_signal_rate(report, CPU_PRESSURE_METRIC, multiplier=100, suffix="%")
        memory_wait = _format_signal_rate(
            report,
            MEMORY_PRESSURE_METRICS[0],
            multiplier=100,
            suffix="%",
        )
        memory_stall = _format_signal_rate(
            report,
            MEMORY_PRESSURE_METRICS[1],
            multiplier=100,
            suffix="%",
        )
        summary.add_row(
            str(index),
            escape(result.host),
            _format_cpu_context(report),
            cpu_psi,
            _format_signal_rate(report, SCHEDSTAT_WAITING_METRIC, suffix=" core-eq"),
            _format_memory_available(report),
            "{}/{}".format(memory_wait, memory_stall),
        )

        swap_in = _format_signal_rate(report, "node_vmstat_pswpin")
        swap_out = _format_signal_rate(report, "node_vmstat_pswpout")
        gaps = _format_signal_gaps(report)
        issue = _format_target_issue(result)
        if issue:
            gaps = "{}; {}".format(gaps, issue) if gaps != "none" else issue
        evidence.add_row(
            escape(result.host),
            _format_scenario(report, "cpu_scheduling_delay"),
            _format_scenario(report, "memory_pressure_reclaim"),
            _format_signal_rate(report, "node_vmstat_pgmajfault"),
            "{}/{}".format(swap_in, swap_out),
            _format_signal_rate(report, "node_vmstat_oom_kill"),
            "CPU {} / MEM {}".format(
                "n/a" if report.cpu_context is None else "{:.1%}".format(report.cpu_context.coverage),
                "n/a" if report.memory_context is None else "{:.1%}".format(report.memory_context.coverage),
            ),
            escape(gaps),
        )

    return summary, evidence


def print_host_performance_table(batch: HostPerformanceBatch) -> None:
    summary, evidence = host_performance_tables(batch)
    console = Console()
    console.print(summary)
    if evidence is not None:
        console.print(evidence)
