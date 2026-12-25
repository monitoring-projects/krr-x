from typing import Optional

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .models import HostRecommendationBatch, HostRecommendationResult, ResourceAssessment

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
