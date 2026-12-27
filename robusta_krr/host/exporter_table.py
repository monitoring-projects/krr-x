from typing import Dict, List, Optional

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .exporter_models import HostExporterBatch, HostExporterSignalSummary, HostExporterStatusBatch

_TARGET_LABELS = {"instance", "job", "hostname", "node", "nodename", "pod", "pod_ip"}


def _state(state: str) -> str:
    labels = {
        "evidence_coincident": "coincident",
        "activity_observed": "active",
        "partial_evidence": "partial",
        "no_activity_observed": "no activity",
        "metrics_unavailable": "no metrics",
        "insufficient_data": "low data",
        "target_down": "down",
        "unmapped_host": "unmapped",
        "ambiguous_target": "ambiguous",
        "family_missing": "missing",
    }
    return labels.get(state, state.replace("_", " "))


def _number(value: Optional[float], unit: str = "") -> str:
    if value is None:
        return "n/a"
    return "{:.3g}{}".format(value, " {}".format(unit) if unit else "")


def _dimensions(labels: Dict[str, str]) -> str:
    dimensions = ["{}={}".format(name, value) for name, value in sorted(labels.items()) if name not in _TARGET_LABELS]
    return ", ".join(dimensions) if dimensions else "-"


def _signal_key(signal: HostExporterSignalSummary) -> tuple:
    return tuple(sorted(signal.labels.items()))


def _paired_signal(
    signals: List[HostExporterSignalSummary], name: str, labels: Dict[str, str]
) -> Optional[HostExporterSignalSummary]:
    key = tuple(sorted(labels.items()))
    return next(
        (signal for signal in signals if signal.name == name and _signal_key(signal) == key),
        None,
    )


def host_exporter_status_table(batch: HostExporterStatusBatch) -> Table:
    table = Table(
        title="{} Exporter Status".format(batch.exporter.upper()),
        caption="{} target series; {} host rows; checked {}".format(
            batch.inventory_series_count, batch.result_count, batch.checked_at.isoformat()
        ),
        show_lines=True,
    )
    table.add_column("Host", style="cyan", no_wrap=True, max_width=14, overflow="ellipsis")
    table.add_column("State", no_wrap=True, max_width=10, overflow="ellipsis")
    table.add_column("Up", no_wrap=True, max_width=3)
    table.add_column("Families", no_wrap=True, max_width=8)
    table.add_column("Missing / profiles", max_width=28, overflow="ellipsis")

    for result in batch.results:
        report = result.report
        if report is None:
            table.add_row(escape(result.host), _state(result.status), "n/a", "n/a", escape(result.error or "-"))
            continue
        available = sum(family.status == "available" for family in report.families.values())
        missing = [name for name, family in report.families.items() if family.status != "available"]
        detail = (
            ", ".join(report.configured_profiles)
            if batch.exporter == "ebpf" and report.configured_profiles
            else ", ".join(name.rsplit("_", 1)[-1] for name in missing) or "-"
        )
        table.add_row(
            escape(result.host),
            _state(report.status),
            "yes" if report.target_up else "no",
            "{}/{}".format(available, len(report.families)),
            escape(detail),
        )
    return table


def host_exporter_table(batch: HostExporterBatch) -> Table:
    if batch.analysis_scenario == "llc-trend":
        return _llc_trend_table(batch)
    if batch.exporter == "pcp":
        return _pcp_table(batch)
    return _ebpf_histogram_table(batch)


def _pcp_table(batch: HostExporterBatch) -> Table:
    table = Table(
        title="PCP Host I/O Pressure Evidence",
        caption="{} targets; window={}..{}; step={}s; rate={}s".format(
            batch.inventory_series_count,
            batch.window_start.isoformat(),
            batch.window_end.isoformat(),
            batch.step_seconds,
            batch.rate_window_seconds,
        ),
        show_lines=True,
    )
    table.add_column("Host", style="cyan", no_wrap=True, max_width=14, overflow="ellipsis")
    table.add_column("State", no_wrap=True, max_width=12, overflow="ellipsis")
    table.add_column("PSI+", justify="right", no_wrap=True, max_width=5)
    table.add_column("Queue+", justify="right", no_wrap=True, max_width=6)
    table.add_column("Coinc.", justify="right", no_wrap=True, max_width=6)
    table.add_column("Cov", justify="right", no_wrap=True, max_width=6)
    table.add_column("Gaps", max_width=20, overflow="ellipsis")

    for result in batch.results:
        report = result.report
        if report is None:
            table.add_row(
                escape(result.host), _state(result.status), "n/a", "n/a", "n/a", "n/a", escape(result.error or "-")
            )
            continue
        scenario = report.scenario
        positive_by_name: Dict[str, int] = {}
        for signal in report.signals:
            positive_by_name[signal.name] = positive_by_name.get(signal.name, 0) + signal.positive_interval_count
        table.add_row(
            escape(result.host),
            _state(scenario.status),
            str(positive_by_name.get("io_psi_some_5m", 0)),
            str(positive_by_name.get("disk_queue_rate", 0)),
            str(scenario.coincident_interval_count),
            "{:.0f}%".format(scenario.coverage * 100),
            escape(", ".join(scenario.missing_signals) or "-"),
        )
    return table


def _ebpf_histogram_table(batch: HostExporterBatch) -> Table:
    table = Table(
        title="eBPF Host Scenario: {}".format(batch.analysis_scenario),
        caption="{} targets; window={}..{}; step={}s; rate={}s; q={}".format(
            batch.inventory_series_count,
            batch.window_start.isoformat(),
            batch.window_end.isoformat(),
            batch.step_seconds,
            batch.rate_window_seconds,
            batch.quantile,
        ),
        show_lines=True,
    )
    table.add_column("Host", style="cyan", no_wrap=True, max_width=14, overflow="ellipsis")
    table.add_column("State", no_wrap=True, max_width=10, overflow="ellipsis")
    table.add_column("Probe / dimensions", max_width=24, overflow="ellipsis")
    table.add_column("P95", no_wrap=True, max_width=15)
    table.add_column("Events/s p95", no_wrap=True, max_width=12)
    table.add_column("Cov", justify="right", no_wrap=True, max_width=6)

    for result in batch.results:
        report = result.report
        if report is None:
            table.add_row(escape(result.host), _state(result.status), "-", "n/a", "n/a", escape(result.error or "-"))
            continue
        quantile_signals = [signal for signal in report.signals if signal.operation == "histogram_quantile"]
        if not quantile_signals:
            table.add_row(
                escape(result.host),
                _state(report.scenario.status),
                ", ".join(report.scenario.missing_signals) or "-",
                "n/a",
                "n/a",
                "{:.0f}%".format(report.scenario.coverage * 100),
            )
            continue
        for signal in quantile_signals:
            paired = _paired_signal(report.signals, _event_signal_name(signal.name), signal.labels)
            table.add_row(
                escape(result.host),
                _state(report.scenario.status),
                escape("{} {}".format(signal.name, _dimensions(signal.labels))),
                _number(signal.p95, signal.unit),
                _number(paired.p95, "events/s") if paired else "n/a",
                "{:.0f}%".format(signal.coverage * 100),
            )
    return table


def _event_signal_name(quantile_name: str) -> str:
    return {
        "block_io_p95": "block_io_events_per_second",
        "shrink_node_p95": "shrink_node_calls_per_second",
        "cephfs_p95": "cephfs_operations_per_second",
        "accept_queue_wait_p95": "accept_queue_samples_per_second",
        "syn_backlog_p95": "syn_backlog_samples_per_second",
    }.get(quantile_name, "")


def _llc_trend_table(batch: HostExporterBatch) -> Table:
    table = Table(
        title="eBPF LLC Matched-Window Trend",
        caption="Baseline {}..{}; comparison {}..{}; same raw event and CPU only".format(
            batch.window_start.isoformat(),
            batch.window_end.isoformat(),
            batch.comparison_start.isoformat() if batch.comparison_start else "n/a",
            batch.comparison_end.isoformat() if batch.comparison_end else "n/a",
        ),
        show_lines=True,
    )
    table.add_column("Host", style="cyan", no_wrap=True, max_width=14, overflow="ellipsis")
    table.add_column("Event / CPU", max_width=22, overflow="ellipsis")
    table.add_column("State", no_wrap=True, max_width=10, overflow="ellipsis")
    table.add_column("B p95 ev/s", no_wrap=True, max_width=11)
    table.add_column("C p95 ev/s", no_wrap=True, max_width=11)
    table.add_column("Delta", no_wrap=True, max_width=9)
    table.add_column("B/C cov", no_wrap=True, max_width=12)

    for result in batch.results:
        report = result.report
        if report is None:
            table.add_row(
                escape(result.host), "-", _state(result.status), "n/a", "n/a", "n/a", escape(result.error or "-")
            )
            continue
        if not report.signals:
            table.add_row(
                escape(result.host),
                "-",
                _state(report.scenario.status),
                "n/a",
                "n/a",
                "n/a",
                "n/a",
            )
            continue
        for signal in report.signals:
            delta = "{:+.1f}%".format(signal.change_percent) if signal.change_percent is not None else "n/a"
            table.add_row(
                escape(result.host),
                escape("{} {}".format(signal.name, _dimensions(signal.labels))),
                _state(signal.status),
                _compact_rate(signal.baseline_p95),
                _compact_rate(signal.comparison_p95),
                delta,
                "{:.0f}/{:.0f}%".format(
                    signal.baseline_coverage * 100,
                    signal.comparison_coverage * 100,
                ),
            )
    return table


def _compact_rate(value: Optional[float]) -> str:
    return "{:.3g}/s".format(value) if value is not None else "n/a"


def print_host_exporter_status_table(batch: HostExporterStatusBatch) -> None:
    Console().print(host_exporter_status_table(batch))


def print_host_exporter_table(batch: HostExporterBatch) -> None:
    Console().print(host_exporter_table(batch))
