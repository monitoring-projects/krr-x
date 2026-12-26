from datetime import datetime, timedelta, timezone
from typing import List, Optional

import typer

from .identity import HostIdentityError
from .models import (
    HostPerformanceAnalysisScenario,
    HostPerformanceBatch,
    HostPerformanceResult,
    HostRecommendationBatch,
    HostRecommendationResult,
)
from .prometheus import (
    MAX_HOST_TARGETS,
    HostPrometheusProvider,
    PrometheusReadClient,
    PrometheusReadError,
    parse_match_label,
)
from .performance import ALL_SCENARIO, CPU_SCENARIO, MEMORY_SCENARIO
from .service import analyze_host, analyze_host_performance, analyze_hosts, analyze_hosts_performance
from .table import print_host_performance_table, print_host_recommendation_table

app = typer.Typer(
    no_args_is_help=True,
    help="Read-only Linux host CPU/memory recommendations and system-performance evidence.",
)

analyze_app = typer.Typer(
    no_args_is_help=True,
    help=(
        "Purpose: inspect one host-wide performance scenario at a time to keep queries and output focused.\n\n"
        "Use `cpu-scheduling` for scheduler wait and CPU PSI, `memory-pressure` for memory PSI and vmstat "
        "activity, or `all` for the broader combined report."
    ),
)


def _parse_headers(values: Optional[List[str]]) -> dict[str, str]:
    headers = {}
    for value in values or []:
        name, separator, header_value = value.partition(":")
        if not separator or not name.strip():
            raise ValueError("HTTP headers must use the form name:value")
        headers[name.strip()] = header_value.strip()
    return headers


@app.command("recommend")
def recommend(
    prometheus_url: str = typer.Option(
        ...,
        "--prometheus-url",
        envvar="PROMETHEUS_URL",
        help="Prometheus-compatible base URL; host mode does not discover it through Kubernetes.",
    ),
    host: Optional[str] = typer.Option(
        None,
        "--host",
        help="Hostname or IP to resolve from node-exporter labels; omit to analyze all matching targets.",
    ),
    match_label: Optional[List[str]] = typer.Option(
        None,
        "--match-label",
        help="Exact target label in name=value form; repeat to filter or disambiguate centralized metrics.",
    ),
    formatter: str = typer.Option(
        "auto",
        "--formatter",
        help="Output format: auto (table for all hosts, JSON for --host), table, or json.",
    ),
    max_targets: int = typer.Option(
        64,
        "--max-targets",
        min=1,
        max=MAX_HOST_TARGETS,
        help="Maximum Prometheus inventory series for all-host mode; exceeding it fails without truncation "
        "(maximum {}).".format(MAX_HOST_TARGETS),
    ),
    prometheus_auth_header: Optional[str] = typer.Option(
        None,
        "--prometheus-auth-header",
        envvar="PROMETHEUS_AUTH_HEADER",
        help="Optional Authorization header. Prefer PROMETHEUS_AUTH_HEADER instead of a command-line value.",
    ),
    prometheus_header: Optional[List[str]] = typer.Option(
        None,
        "--prometheus-header",
        help="Additional HTTP header in name:value form; repeat as needed.",
    ),
    verify_tls: bool = typer.Option(
        True,
        "--verify-tls/--no-verify-tls",
        help="Verify the Prometheus server TLS certificate.",
    ),
    window_days: int = typer.Option(14, "--window-days", min=1, help="Historical analysis window in days."),
    step_seconds: int = typer.Option(300, "--step-seconds", min=1, help="Range-query resolution in seconds."),
    rate_window_seconds: int = typer.Option(
        300, "--rate-window-seconds", min=1, help="Rate interval for node_cpu_seconds_total."
    ),
    percentile_value: float = typer.Option(
        95.0, "--percentile", min=0.0, max=100.0, help="Percentile used for CPU and memory occupancy."
    ),
    cpu_target_utilization: Optional[float] = typer.Option(
        None,
        "--cpu-target-utilization",
        help="Explicit CPU target in the range (0, 1]; omit to report observations without a capacity candidate.",
    ),
    memory_target_utilization: Optional[float] = typer.Option(
        None,
        "--memory-target-utilization",
        help="Explicit memory target in the range (0, 1]; omit to report observations without a capacity candidate.",
    ),
    minimum_samples: int = typer.Option(100, "--minimum-samples", min=1),
    minimum_coverage: float = typer.Option(
        0.8, "--minimum-coverage", min=0.0, max=1.0, help="Minimum fraction of expected points required."
    ),
    max_query_points: int = typer.Option(10000, "--max-query-points", min=1),
    max_response_bytes: int = typer.Option(
        16 * 1024 * 1024,
        "--max-response-bytes",
        min=1,
        help="Maximum response body size for each Prometheus API query.",
    ),
    timeout_seconds: int = typer.Option(20, "--timeout-seconds", min=1),
) -> None:
    """Analyze one Linux host or all matching node-exporter targets."""
    try:
        formatter = formatter.lower()
        if formatter not in ("auto", "table", "json"):
            raise ValueError("--formatter must be one of: auto, table, json")
        match_labels = dict(parse_match_label(value) for value in (match_label or []))
        if len(match_labels) != len(match_label or []):
            raise ValueError("each --match-label name may be provided only once")
        headers = _parse_headers(prometheus_header)
        if prometheus_auth_header:
            headers["Authorization"] = prometheus_auth_header

        client = PrometheusReadClient(
            prometheus_url,
            headers=headers,
            verify_tls=verify_tls,
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
        )
        provider = HostPrometheusProvider(client)
        end = datetime.now(timezone.utc).replace(microsecond=0)
        start = end - timedelta(days=window_days)
        output_format = formatter if formatter != "auto" else ("table" if host is None else "json")
        if host is None:
            batch = analyze_hosts(
                provider=provider,
                match_labels=match_labels,
                start=start,
                end=end,
                step_seconds=step_seconds,
                rate_window_seconds=rate_window_seconds,
                percentile_value=percentile_value,
                cpu_target_utilization=cpu_target_utilization,
                memory_target_utilization=memory_target_utilization,
                minimum_samples=minimum_samples,
                minimum_coverage=minimum_coverage,
                max_points=max_query_points,
                max_targets=max_targets,
            )
            if output_format == "table":
                print_host_recommendation_table(batch)
            else:
                typer.echo(batch.json(indent=2, sort_keys=True))
            if any(result.status != "ok" for result in batch.results):
                raise typer.Exit(code=1)
            return

        report = analyze_host(
            provider=provider,
            host=host,
            match_labels=match_labels,
            start=start,
            end=end,
            step_seconds=step_seconds,
            rate_window_seconds=rate_window_seconds,
            percentile_value=percentile_value,
            cpu_target_utilization=cpu_target_utilization,
            memory_target_utilization=memory_target_utilization,
            minimum_samples=minimum_samples,
            minimum_coverage=minimum_coverage,
            max_points=max_query_points,
        )
    except (HostIdentityError, PrometheusReadError, ValueError) as error:
        typer.echo("error: {}".format(error), err=True)
        raise typer.Exit(code=2)

    if output_format == "table":
        result = HostRecommendationResult(
            host=report.identity.name,
            status="ok",
            identity=report.identity,
            report=report,
        )
        print_host_recommendation_table(
            HostRecommendationBatch(inventory_series_count=1, result_count=1, results=[result])
        )
    else:
        typer.echo(report.json(indent=2, sort_keys=True))


def _run_performance_analysis(
    analysis_scenario: HostPerformanceAnalysisScenario,
    prometheus_url: str,
    host: Optional[str],
    formatter: str,
    max_targets: int,
    match_label: Optional[List[str]],
    prometheus_auth_header: Optional[str],
    prometheus_header: Optional[List[str]],
    verify_tls: bool,
    window_days: int,
    step_seconds: int,
    rate_window_seconds: int,
    percentile_value: float,
    minimum_samples: int,
    minimum_coverage: float,
    max_query_points: int,
    max_response_bytes: int,
    timeout_seconds: int,
) -> None:
    try:
        formatter = formatter.lower()
        if formatter not in ("table", "json"):
            raise ValueError("--formatter must be one of: table, json")
        match_labels = dict(parse_match_label(value) for value in (match_label or []))
        if len(match_labels) != len(match_label or []):
            raise ValueError("each --match-label name may be provided only once")
        headers = _parse_headers(prometheus_header)
        if prometheus_auth_header:
            headers["Authorization"] = prometheus_auth_header

        client = PrometheusReadClient(
            prometheus_url,
            headers=headers,
            verify_tls=verify_tls,
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
        )
        provider = HostPrometheusProvider(client)
        end = datetime.now(timezone.utc).replace(microsecond=0)
        start = end - timedelta(days=window_days)
        if host is None:
            batch = analyze_hosts_performance(
                provider=provider,
                match_labels=match_labels,
                start=start,
                end=end,
                step_seconds=step_seconds,
                rate_window_seconds=rate_window_seconds,
                percentile_value=percentile_value,
                minimum_samples=minimum_samples,
                minimum_coverage=minimum_coverage,
                max_points=max_query_points,
                max_targets=max_targets,
                analysis_scenario=analysis_scenario,
            )
            if formatter == "json":
                typer.echo(batch.json(indent=2, sort_keys=True))
            else:
                print_host_performance_table(batch)
            if any(result.status != "ok" for result in batch.results):
                raise typer.Exit(code=1)
            return

        report = analyze_host_performance(
            provider=provider,
            host=host,
            match_labels=match_labels,
            start=start,
            end=end,
            step_seconds=step_seconds,
            rate_window_seconds=rate_window_seconds,
            percentile_value=percentile_value,
            minimum_samples=minimum_samples,
            minimum_coverage=minimum_coverage,
            max_points=max_query_points,
            analysis_scenario=analysis_scenario,
        )
    except (HostIdentityError, PrometheusReadError, ValueError) as error:
        typer.echo("error: {}".format(error), err=True)
        raise typer.Exit(code=2)

    if formatter == "json":
        typer.echo(report.json(indent=2, sort_keys=True))
        return

    batch = HostPerformanceBatch(
        analysis_scenario=analysis_scenario,
        inventory_series_count=1,
        result_count=1,
        window_start=report.window_start,
        window_end=report.window_end,
        step_seconds=report.step_seconds,
        rate_window_seconds=report.rate_window_seconds,
        percentile=report.percentile,
        minimum_samples=report.minimum_samples,
        minimum_coverage=report.minimum_coverage,
        results=[
            HostPerformanceResult(
                host=report.identity.name,
                status="ok",
                identity=report.identity,
                report=report,
            )
        ],
    )
    print_host_performance_table(batch)


def _make_performance_command(analysis_scenario: HostPerformanceAnalysisScenario):
    def command(
        prometheus_url: str = typer.Option(
            ...,
            "--prometheus-url",
            envvar="PROMETHEUS_URL",
            help="Prometheus-compatible base URL; host mode does not discover it through Kubernetes.",
        ),
        host: Optional[str] = typer.Option(
            None,
            "--host",
            help="Hostname or IP; omit to analyze this scenario across the bounded target inventory.",
        ),
        formatter: str = typer.Option(
            "table",
            "--formatter",
            help="Output format: table (default) or JSON for this scenario's report or batch.",
        ),
        max_targets: int = typer.Option(
            64,
            "--max-targets",
            min=1,
            max=MAX_HOST_TARGETS,
            help="Maximum inventory series for all-target mode; exceeding it fails without truncation "
            "(maximum {}).".format(MAX_HOST_TARGETS),
        ),
        match_label: Optional[List[str]] = typer.Option(
            None,
            "--match-label",
            help="Exact target label in name=value form; repeat to filter or disambiguate centralized metrics.",
        ),
        prometheus_auth_header: Optional[str] = typer.Option(
            None,
            "--prometheus-auth-header",
            envvar="PROMETHEUS_AUTH_HEADER",
            help="Optional Authorization header. Prefer PROMETHEUS_AUTH_HEADER instead of a command-line value.",
        ),
        prometheus_header: Optional[List[str]] = typer.Option(
            None,
            "--prometheus-header",
            help="Additional HTTP header in name:value form; repeat as needed.",
        ),
        verify_tls: bool = typer.Option(
            True,
            "--verify-tls/--no-verify-tls",
            help="Verify the Prometheus server TLS certificate.",
        ),
        window_days: int = typer.Option(14, "--window-days", min=1, help="Historical analysis window in days."),
        step_seconds: int = typer.Option(300, "--step-seconds", min=1, help="Range-query resolution in seconds."),
        rate_window_seconds: int = typer.Option(
            300, "--rate-window-seconds", min=1, help="Rate interval for counter-based node-exporter metrics."
        ),
        percentile_value: float = typer.Option(
            95.0, "--percentile", min=0.0, max=100.0, help="Percentile used for the rate summaries."
        ),
        minimum_samples: int = typer.Option(100, "--minimum-samples", min=1),
        minimum_coverage: float = typer.Option(
            0.8, "--minimum-coverage", min=0.0, max=1.0, help="Minimum fraction of expected points required."
        ),
        max_query_points: int = typer.Option(10000, "--max-query-points", min=1),
        max_response_bytes: int = typer.Option(
            16 * 1024 * 1024,
            "--max-response-bytes",
            min=1,
            help="Maximum response body size for each Prometheus API query.",
        ),
        timeout_seconds: int = typer.Option(20, "--timeout-seconds", min=1),
    ) -> None:
        _run_performance_analysis(
            analysis_scenario=analysis_scenario,
            prometheus_url=prometheus_url,
            host=host,
            formatter=formatter,
            max_targets=max_targets,
            match_label=match_label,
            prometheus_auth_header=prometheus_auth_header,
            prometheus_header=prometheus_header,
            verify_tls=verify_tls,
            window_days=window_days,
            step_seconds=step_seconds,
            rate_window_seconds=rate_window_seconds,
            percentile_value=percentile_value,
            minimum_samples=minimum_samples,
            minimum_coverage=minimum_coverage,
            max_query_points=max_query_points,
            max_response_bytes=max_response_bytes,
            timeout_seconds=timeout_seconds,
        )

    command.__name__ = "analyze_{}".format(analysis_scenario)
    return command


analyze_app.command(
    "cpu-scheduling",
    help=(
        "Purpose: correlate node-exporter scheduler wait with CPU PSI and busy-core context.\n\n"
        "Use when: host latency or throughput suggests runnable-task delay. The signals are host-wide evidence, "
        "not process attribution or causal proof."
    ),
)(_make_performance_command(CPU_SCENARIO))

analyze_app.command(
    "memory-pressure",
    help=(
        "Purpose: correlate memory PSI with available-memory context and vmstat reclaim, fault, swap, and OOM rates.\n\n"
        "Use when: investigating host memory stalls, reclaim activity, swapping, or OOM events. Optional metrics "
        "remain explicit when unavailable."
    ),
)(_make_performance_command(MEMORY_SCENARIO))

analyze_app.command(
    "all",
    help=(
        "Purpose: run both CPU-scheduling and memory-pressure analyses.\n\n"
        "Use when: a broad host-performance overview is needed. This produces more data; prefer a focused "
        "subcommand for routine investigation."
    ),
)(_make_performance_command(ALL_SCENARIO))

app.add_typer(analyze_app, name="analyze")
