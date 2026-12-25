from datetime import datetime, timedelta, timezone
from typing import List, Optional

import typer

from .identity import HostIdentityError
from .models import HostRecommendationBatch, HostRecommendationResult
from .prometheus import (
    MAX_HOST_TARGETS,
    HostPrometheusProvider,
    PrometheusReadClient,
    PrometheusReadError,
    parse_match_label,
)
from .service import analyze_host, analyze_hosts
from .table import print_host_recommendation_table

app = typer.Typer(
    no_args_is_help=True,
    help="Read-only CPU and memory recommendations for one or all Linux hosts.",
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
