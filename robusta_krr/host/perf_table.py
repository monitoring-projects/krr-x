from typing import Optional

from rich.console import Console
from rich.table import Table

from .models import HostPerfBatch, HostPerfCollectorStatusBatch, HostPerfTrendBatch


def _rate(value: Optional[float]) -> str:
    return "{:.3g}".format(value) if value is not None else "n/a"


def _coverage(value: float) -> str:
    return "{:.1f}%".format(value * 100.0)


def _metric_label(metric_name: str) -> str:
    name = metric_name.replace("node_perf_", "").replace("_total", "")
    labels = {
        "cpu_migrations": "migrations",
        "context_switches": "ctx switches",
        "minor_faults": "minor faults",
        "major_faults": "major faults",
        "cache_refs": "cache refs",
        "cache_misses": "cache misses",
        "branch_instructions": "branch instr",
        "branch_misses": "branch misses",
    }
    return labels.get(name, name.replace("_", " "))


def _state_label(state: str) -> str:
    labels = {
        "evidence_coincident": "coincident",
        "evidence_partial": "partial",
        "partial_evidence": "partial",
        "no_evidence_observed": "none",
        "metrics_unavailable": "no metrics",
        "insufficient_data": "low data",
        "no_coincidence": "none",
        "collector_failed": "failed",
        "query_error": "error",
    }
    return labels.get(state, state.replace("_", " "))


def _issue_text(report) -> str:
    issues = []
    for metric in report.metrics.values():
        if metric.status != "available":
            issues.append("{}:{}".format(_metric_label(metric.metric_name), metric.status))
    if report.scenario.status in ("metrics_unavailable", "insufficient_data"):
        issues.append(report.scenario.status)
    return "; ".join(issues) if issues else "-"


def print_host_perf_table(batch: HostPerfBatch) -> None:
    table = Table(
        title="Node-exporter Perf Evidence: {}".format(batch.analysis_scenario),
        caption=(
            "{} targets, {} hosts; step={}s, rate={}s; p{}".format(
                batch.inventory_series_count,
                batch.result_count,
                batch.step_seconds,
                batch.rate_window_seconds,
                batch.percentile,
            )
        ),
        show_lines=True,
    )
    table.add_column("Host", style="cyan", no_wrap=True, max_width=12, overflow="ellipsis")
    table.add_column("State", no_wrap=True, max_width=10, overflow="ellipsis")
    table.add_column("C/P", justify="right", no_wrap=True, max_width=5)
    table.add_column("Cov", justify="right", no_wrap=True, max_width=4)
    table.add_column("Perf p{}".format(batch.percentile), max_width=18, overflow="ellipsis")
    table.add_column("Gaps", max_width=9, overflow="ellipsis")

    for result in batch.results:
        if result.report is None:
            table.add_row(
                result.host,
                result.status,
                "n/a",
                "n/a",
                "n/a",
                result.error or "-",
            )
            continue
        report = result.report
        perf_rates = [
            "{}={}".format(
                _metric_label(metric.metric_name),
                _rate(metric.percentile_rate),
            )
            for metric in report.metrics.values()
            if metric.metric_name.startswith("node_perf_")
        ]
        sample_summary = "{}/{}".format(
            report.scenario.coincident_sample_count,
            report.scenario.positive_sample_count,
        )
        table.add_row(
            result.host,
            _state_label(report.scenario.status),
            sample_summary,
            _coverage(report.scenario.coverage),
            "\n".join(perf_rates) or "n/a",
            _issue_text(report),
        )
    Console().print(table)


def print_host_perf_trend_table(batch: HostPerfTrendBatch) -> None:
    table = Table(
        title="Node-exporter Hardware Perf Trend",
        caption=(
            "B {}..{}; C {}..{}; p{} unscaled same-event rates on common CPUs".format(
                batch.baseline_start.isoformat(),
                batch.baseline_end.isoformat(),
                batch.comparison_start.isoformat(),
                batch.comparison_end.isoformat(),
                batch.percentile,
            )
        ),
        show_lines=True,
    )
    table.add_column("Host", style="cyan", no_wrap=True, max_width=12, overflow="ellipsis")
    table.add_column("Event", no_wrap=True, max_width=13, overflow="ellipsis")
    table.add_column("State", no_wrap=True, max_width=9, overflow="ellipsis")
    table.add_column("B/N", justify="right", no_wrap=True, max_width=7)
    table.add_column("Delta%", justify="right", no_wrap=True, max_width=6)
    table.add_column("CPUs", justify="right", no_wrap=True, max_width=4)
    table.add_column("Cov%", justify="right", no_wrap=True, max_width=7)

    for result in batch.results:
        if result.report is None:
            table.add_row(
                result.host,
                "n/a",
                _state_label(result.status),
                "n/a",
                "n/a",
                "n/a",
                result.error or "n/a",
            )
            continue
        for metric in result.report.metrics.values():
            change = "{:+.1f}%".format(metric.change_percent) if metric.change_percent is not None else "n/a"
            table.add_row(
                result.host,
                _metric_label(metric.metric_name),
                _state_label(metric.status),
                "{}/{}".format(
                    _rate(metric.baseline_percentile_rate),
                    _rate(metric.comparison_percentile_rate),
                ),
                change,
                str(metric.common_cpu_series_count),
                "{:.0f}/{:.0f}".format(
                    metric.baseline_coverage * 100.0,
                    metric.comparison_coverage * 100.0,
                ),
            )
    Console().print(table)


def print_host_perf_status_table(batch: HostPerfCollectorStatusBatch) -> None:
    table = Table(
        title="Node-exporter Perf Status",
        caption=(
            "Checked at {}; Families = present/checked; OK = collector success".format(batch.checked_at.isoformat())
        ),
        show_lines=True,
    )
    table.add_column("Host", style="cyan", no_wrap=True, max_width=12, overflow="ellipsis")
    table.add_column("State", no_wrap=True, max_width=10, overflow="ellipsis")
    table.add_column("OK?", no_wrap=True, max_width=3)
    table.add_column("Families", no_wrap=True, max_width=8)
    table.add_column("Missing", max_width=18, overflow="ellipsis")
    table.add_column("Issue", max_width=10, overflow="ellipsis")

    for result in batch.results:
        if result.report is None:
            table.add_row(
                result.host,
                _state_label(result.status),
                "n/a",
                "n/a",
                "-",
                result.error or "-",
            )
            continue
        report = result.report
        available_count = sum(family.status == "available" for family in report.families.values())
        missing = [
            "{}:{}".format(
                _metric_label(name),
                {"missing": "miss", "ambiguous": "ambig"}.get(family.status, family.status),
            )
            for name, family in report.families.items()
            if family.status != "available"
        ]
        issue = "-"
        if report.status != "available":
            issue = _state_label(report.status)
        elif report.success is not True:
            issue = "check families"
        table.add_row(
            result.host,
            _state_label(report.status),
            "yes" if report.success is True else "no" if report.success is False else "n/a",
            "{}/{}".format(available_count, len(report.families)),
            "\n".join(missing) or "-",
            issue,
        )
    Console().print(table)
