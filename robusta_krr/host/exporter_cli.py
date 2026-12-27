import inspect
from datetime import datetime, timedelta, timezone
from typing import List, Optional

import typer

from .exporter_prometheus import HostExporterPrometheusProvider
from .exporter_service import analyze_ebpf_llc_trend, analyze_exporter_scenario, analyze_exporter_status
from .exporter_table import print_host_exporter_status_table, print_host_exporter_table
from .identity import HostIdentityError
from .prometheus import (
    MAX_HOST_TARGETS,
    AmbiguousHostTarget,
    HostInventoryLimitExceeded,
    HostTargetNotFound,
    PrometheusReadClient,
    PrometheusReadError,
    parse_match_label,
)

pcp_app = typer.Typer(
    no_args_is_help=True,
    help=(
        "Purpose: analyze PCP-derived host pressure evidence without changing the exporter or host.\n\n"
        "Use `status` to verify the pmproxy metrics endpoint and family coverage, or `io-pressure` to compare "
        "host-wide I/O PSI with per-device queue and activity context."
    ),
)

ebpf_app = typer.Typer(
    no_args_is_help=True,
    help=(
        "Purpose: analyze only the eBPF exporter families present in Prometheus, with pod-to-node identity "
        "resolved through kube_pod_info.\n\n"
        "Use `block-io-latency`, `reclaim-latency`, `cephfs-latency`, or `tcp-listener-pressure` for probe-boundary "
        "histograms; use `llc-trend` only for same-event, same-CPU matched-window comparisons."
    ),
)


def _parse_match_labels(values: Optional[List[str]]) -> dict:
    labels = dict(parse_match_label(value) for value in (values or []))
    if len(labels) != len(values or []):
        raise ValueError("each --match-label name may be provided only once")
    return labels


def _make_provider(
    prometheus_url: str,
    auth_header: Optional[str],
    extra_headers: Optional[List[str]],
    verify_tls: bool,
    timeout_seconds: int,
    max_response_bytes: int,
) -> HostExporterPrometheusProvider:
    headers = {}
    for value in extra_headers or []:
        name, separator, header_value = value.partition(":")
        if not separator or not name.strip():
            raise ValueError("--prometheus-header must use the form name:value")
        headers[name.strip()] = header_value.strip()
    if auth_header:
        headers["Authorization"] = auth_header
    client = PrometheusReadClient(
        prometheus_url,
        headers=headers,
        verify_tls=verify_tls,
        timeout_seconds=timeout_seconds,
        max_response_bytes=max_response_bytes,
    )
    return HostExporterPrometheusProvider(client)


def _parse_rfc3339(value: str, option_name: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("{} must be an ISO-8601 timestamp with a timezone".format(option_name)) from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("{} must include a timezone".format(option_name))
    return parsed.astimezone(timezone.utc)


def _window(window_minutes: int) -> tuple:
    if window_minutes < 1:
        raise ValueError("--window-minutes must be positive")
    end = datetime.now(timezone.utc).replace(microsecond=0)
    return end - timedelta(minutes=window_minutes), end


def _emit_status(batch, formatter: str) -> None:
    if formatter == "json":
        typer.echo(batch.json(indent=2, sort_keys=True))
    elif formatter == "table":
        print_host_exporter_status_table(batch)
    else:
        raise ValueError("--formatter must be table or json")


def _emit_scenario(batch, formatter: str) -> None:
    if formatter == "json":
        typer.echo(batch.json(indent=2, sort_keys=True))
    elif formatter == "table":
        print_host_exporter_table(batch)
    else:
        raise ValueError("--formatter must be table or json")


def _status_exit_code(batch) -> int:
    failures = {"target_down", "unmapped_host", "ambiguous_target", "family_missing"}
    return 1 if any(result.status in failures for result in batch.results) else 0


def _scenario_exit_code(batch) -> int:
    if any(result.status != "ok" for result in batch.results):
        return 1
    invalid = {"metrics_unavailable", "insufficient_data"}
    return 1 if all(result.report.scenario.status in invalid for result in batch.results if result.report) else 0


def _run_status(
    exporter: str,
    prometheus_url: str,
    host: Optional[str],
    namespace: Optional[str],
    target_port: int,
    match_label: Optional[List[str]],
    max_targets: int,
    auth_header: Optional[str],
    prometheus_header: Optional[List[str]],
    verify_tls: bool,
    timeout_seconds: int,
    max_response_bytes: int,
    formatter: str,
) -> None:
    try:
        provider = _make_provider(
            prometheus_url,
            auth_header,
            prometheus_header,
            verify_tls,
            timeout_seconds,
            max_response_bytes,
        )
        batch = analyze_exporter_status(
            provider=provider,
            exporter=exporter,
            target_port=target_port,
            match_labels=_parse_match_labels(match_label),
            max_targets=max_targets,
            checked_at=datetime.now(timezone.utc),
            host=host,
            namespace=namespace,
        )
        _emit_status(batch, formatter)
    except (
        AmbiguousHostTarget,
        HostIdentityError,
        HostInventoryLimitExceeded,
        HostTargetNotFound,
        PrometheusReadError,
        ValueError,
    ) as error:
        typer.echo("error: {}".format(error), err=True)
        raise typer.Exit(code=2)
    if _status_exit_code(batch):
        raise typer.Exit(code=1)


def _run_scenario(
    exporter: str,
    scenario: str,
    prometheus_url: str,
    host: Optional[str],
    namespace: Optional[str],
    target_port: int,
    match_label: Optional[List[str]],
    max_targets: int,
    auth_header: Optional[str],
    prometheus_header: Optional[List[str]],
    verify_tls: bool,
    timeout_seconds: int,
    max_response_bytes: int,
    formatter: str,
    window_minutes: int,
    step_seconds: int,
    rate_window_seconds: int,
    minimum_samples: int,
    minimum_coverage: float,
    max_query_points: int,
    quantile: float,
) -> None:
    try:
        start, end = _window(window_minutes)
        provider = _make_provider(
            prometheus_url,
            auth_header,
            prometheus_header,
            verify_tls,
            timeout_seconds,
            max_response_bytes,
        )
        batch = analyze_exporter_scenario(
            provider=provider,
            exporter=exporter,
            scenario=scenario,
            target_port=target_port,
            match_labels=_parse_match_labels(match_label),
            start=start,
            end=end,
            step_seconds=step_seconds,
            rate_window_seconds=rate_window_seconds,
            minimum_samples=minimum_samples,
            minimum_coverage=minimum_coverage,
            max_points=max_query_points,
            max_targets=max_targets,
            host=host,
            namespace=namespace,
            quantile=quantile,
        )
        _emit_scenario(batch, formatter)
    except (
        AmbiguousHostTarget,
        HostIdentityError,
        HostInventoryLimitExceeded,
        HostTargetNotFound,
        PrometheusReadError,
        ValueError,
    ) as error:
        typer.echo("error: {}".format(error), err=True)
        raise typer.Exit(code=2)
    if _scenario_exit_code(batch):
        raise typer.Exit(code=1)


def _common_options(
    target_port: int,
    port_help: str,
    namespace: bool = False,
) -> dict:
    options = {
        "prometheus_url": typer.Option(..., "--prometheus-url", envvar="PROMETHEUS_URL"),
        "host": typer.Option(
            None, "--host", help="Hostname, IP, or exporter instance; omit for the bounded inventory."
        ),
        "target_port": typer.Option(target_port, "--target-port", min=1, max=65535, help=port_help),
        "match_label": typer.Option(
            None,
            "--match-label",
            help="Exact Prometheus target label in name=value form; repeat to scope or disambiguate.",
        ),
        "max_targets": typer.Option(
            64,
            "--max-targets",
            min=1,
            max=MAX_HOST_TARGETS,
            help="Maximum exporter targets; excess inventory fails without truncation.",
        ),
        "prometheus_auth_header": typer.Option(
            None,
            "--prometheus-auth-header",
            envvar="PROMETHEUS_AUTH_HEADER",
            help="Optional Authorization header; prefer the environment variable over a command-line value.",
        ),
        "prometheus_header": typer.Option(
            None, "--prometheus-header", help="Additional HTTP header in name:value form; repeat as needed."
        ),
        "verify_tls": typer.Option(True, "--verify-tls/--no-verify-tls"),
        "timeout_seconds": typer.Option(20, "--timeout-seconds", min=1),
        "max_response_bytes": typer.Option(16 * 1024 * 1024, "--max-response-bytes", min=1),
        "formatter": typer.Option("table", "--formatter", help="Output format: table or json."),
    }
    if namespace:
        options["namespace"] = typer.Option(
            ...,
            "--namespace",
            help="Kubernetes namespace used for kube_pod_info pod-IP-to-node mapping.",
        )
    return options


def _configure_namespace_callback(command, namespace: bool) -> None:
    if namespace:
        command.__annotations__["namespace_value"] = str
        return

    signature = inspect.signature(command)
    command.__signature__ = signature.replace(
        parameters=[parameter for parameter in signature.parameters.values() if parameter.name != "namespace_value"]
    )
    command.__annotations__.pop("namespace_value", None)


def _status_command(exporter: str, default_port: int, port_help: str, namespace: bool = False) -> None:
    options = _common_options(default_port, port_help, namespace)

    def command(
        prometheus_url: str = options["prometheus_url"],
        host: Optional[str] = options["host"],
        target_port: int = options["target_port"],
        match_label: Optional[List[str]] = options["match_label"],
        max_targets: int = options["max_targets"],
        prometheus_auth_header: Optional[str] = options["prometheus_auth_header"],
        prometheus_header: Optional[List[str]] = options["prometheus_header"],
        verify_tls: bool = options["verify_tls"],
        timeout_seconds: int = options["timeout_seconds"],
        max_response_bytes: int = options["max_response_bytes"],
        formatter: str = options["formatter"],
        namespace_value: Optional[str] = options.get("namespace"),
    ) -> None:
        _run_status(
            exporter,
            prometheus_url,
            host,
            namespace_value,
            target_port,
            match_label,
            max_targets,
            prometheus_auth_header,
            prometheus_header,
            verify_tls,
            timeout_seconds,
            max_response_bytes,
            formatter,
        )

    command.__name__ = "{}_status".format(exporter)
    _configure_namespace_callback(command, namespace)
    if exporter == "pcp":
        pcp_app.command(
            "status",
            help=(
                "Purpose: verify PCP pmproxy target health and the supported I/O-pressure families.\n\n"
                "Use before io-pressure to distinguish exporter, scrape, and family-coverage gaps."
            ),
        )(command)
    else:
        ebpf_app.command(
            "status",
            help=(
                "Purpose: verify eBPF exporter target health, supported families, and configured profile names.\n\n"
                "Use before an eBPF scenario. Configured profiles do not prove that every BPF program attached."
            ),
        )(command)


def _scenario_command(
    app: typer.Typer,
    exporter: str,
    scenario: str,
    default_port: int,
    port_help: str,
    help_text: str,
    namespace: bool = False,
) -> None:
    options = _common_options(default_port, port_help, namespace)
    options.update(
        {
            "window_minutes": typer.Option(30, "--window-minutes", min=1, max=10080),
            "step_seconds": typer.Option(60, "--step-seconds", min=1),
            "rate_window_seconds": typer.Option(300, "--rate-window-seconds", min=1),
            "minimum_samples": typer.Option(10, "--minimum-samples", min=1),
            "minimum_coverage": typer.Option(0.8, "--minimum-coverage", min=0.0, max=1.0),
            "max_query_points": typer.Option(10000, "--max-query-points", min=1),
            "quantile": typer.Option(0.95, "--quantile", min=0.01, max=0.99),
        }
    )

    def command(
        prometheus_url: str = options["prometheus_url"],
        host: Optional[str] = options["host"],
        target_port: int = options["target_port"],
        match_label: Optional[List[str]] = options["match_label"],
        max_targets: int = options["max_targets"],
        prometheus_auth_header: Optional[str] = options["prometheus_auth_header"],
        prometheus_header: Optional[List[str]] = options["prometheus_header"],
        verify_tls: bool = options["verify_tls"],
        timeout_seconds: int = options["timeout_seconds"],
        max_response_bytes: int = options["max_response_bytes"],
        formatter: str = options["formatter"],
        window_minutes: int = options["window_minutes"],
        step_seconds: int = options["step_seconds"],
        rate_window_seconds: int = options["rate_window_seconds"],
        minimum_samples: int = options["minimum_samples"],
        minimum_coverage: float = options["minimum_coverage"],
        max_query_points: int = options["max_query_points"],
        quantile: float = options["quantile"],
        namespace_value: Optional[str] = options.get("namespace"),
    ) -> None:
        _run_scenario(
            exporter,
            scenario,
            prometheus_url,
            host,
            namespace_value,
            target_port,
            match_label,
            max_targets,
            prometheus_auth_header,
            prometheus_header,
            verify_tls,
            timeout_seconds,
            max_response_bytes,
            formatter,
            window_minutes,
            step_seconds,
            rate_window_seconds,
            minimum_samples,
            minimum_coverage,
            max_query_points,
            quantile,
        )

    command.__name__ = "{}_{}".format(exporter, scenario.replace("-", "_"))
    _configure_namespace_callback(command, namespace)
    app.command(scenario, help=help_text)(command)


_status_command(
    "pcp",
    44322,
    "PCP pmproxy metrics target port; filter away other pmproxy service ports.",
)
_scenario_command(
    pcp_app,
    "pcp",
    "io-pressure",
    44322,
    "PCP pmproxy metrics target port; filter away other pmproxy service ports.",
    (
        "Purpose: compare host-wide I/O PSI with per-device queue and activity evidence.\n\n"
        "Use when investigating storage-related host pressure. Coincidence is not device-level attribution or "
        "causal proof; metric units remain unspecified when PCP metadata omits them."
    ),
)
_status_command(
    "ebpf",
    9435,
    "eBPF Prometheus target port (pod port); this is distinct from the Kubernetes Service port.",
    namespace=True,
)
_scenario_command(
    ebpf_app,
    "ebpf",
    "block-io-latency",
    9435,
    "eBPF Prometheus target port (pod port); this is distinct from the Kubernetes Service port.",
    (
        "Purpose: report block request issue-to-completion latency by device and operation.\n\n"
        "Use to identify per-device latency outliers; this is not application I/O latency."
    ),
    namespace=True,
)
_scenario_command(
    ebpf_app,
    "ebpf",
    "reclaim-latency",
    9435,
    "eBPF Prometheus target port (pod port); this is distinct from the Kubernetes Service port.",
    (
        "Purpose: report shrink_node kernel-function duration and event rate.\n\n"
        "Use as host reclaim-path context; it does not identify a process or prove reclaim caused a workload stall."
    ),
    namespace=True,
)
_scenario_command(
    ebpf_app,
    "ebpf",
    "cephfs-latency",
    9435,
    "eBPF Prometheus target port (pod port); this is distinct from the Kubernetes Service port.",
    (
        "Purpose: report latency at the instrumented CephFS kernel-operation boundary.\n\n"
        "Use as a low-level filesystem signal, not as end-to-end CephFS or application latency."
    ),
    namespace=True,
)
_scenario_command(
    ebpf_app,
    "ebpf",
    "tcp-listener-pressure",
    9435,
    "eBPF Prometheus target port (pod port); this is distinct from the Kubernetes Service port.",
    (
        "Purpose: report accept-queue wait and observed SYN-backlog size distributions.\n\n"
        "Use to inspect listener pressure; these are not client response time or retransmission metrics."
    ),
    namespace=True,
)


@ebpf_app.command(
    "llc-trend",
    help=(
        "Purpose: compare raw LLC reference and miss event rates for the same event and CPU across two explicit "
        "windows.\n\n"
        "Use only for workload-matched windows with unchanged PMU/exporter configuration. The counters are "
        "architecture-dependent and unscaled; no hit ratio, IPC, or efficiency is derived."
    ),
)
def ebpf_llc_trend(
    prometheus_url: str = typer.Option(..., "--prometheus-url", envvar="PROMETHEUS_URL"),
    namespace: str = typer.Option(..., "--namespace", help="Namespace used for kube_pod_info host mapping."),
    baseline_start: str = typer.Option(..., "--baseline-start", help="ISO-8601 timestamp with timezone."),
    baseline_end: str = typer.Option(..., "--baseline-end", help="ISO-8601 timestamp with timezone."),
    comparison_start: str = typer.Option(..., "--comparison-start", help="ISO-8601 timestamp with timezone."),
    comparison_end: str = typer.Option(..., "--comparison-end", help="ISO-8601 timestamp with timezone."),
    host: Optional[str] = typer.Option(None, "--host", help="Omit to compare the bounded target inventory."),
    target_port: int = typer.Option(
        9435,
        "--target-port",
        min=1,
        max=65535,
        help="eBPF Prometheus target port (pod port), distinct from the Service port.",
    ),
    match_label: Optional[List[str]] = typer.Option(None, "--match-label"),
    max_targets: int = typer.Option(64, "--max-targets", min=1, max=MAX_HOST_TARGETS),
    prometheus_auth_header: Optional[str] = typer.Option(
        None, "--prometheus-auth-header", envvar="PROMETHEUS_AUTH_HEADER"
    ),
    prometheus_header: Optional[List[str]] = typer.Option(None, "--prometheus-header"),
    verify_tls: bool = typer.Option(True, "--verify-tls/--no-verify-tls"),
    timeout_seconds: int = typer.Option(20, "--timeout-seconds", min=1),
    max_response_bytes: int = typer.Option(16 * 1024 * 1024, "--max-response-bytes", min=1),
    formatter: str = typer.Option("table", "--formatter", help="Output format: table or json."),
    step_seconds: int = typer.Option(60, "--step-seconds", min=1),
    rate_window_seconds: int = typer.Option(300, "--rate-window-seconds", min=1),
    percentile_value: float = typer.Option(95.0, "--percentile", min=0.0, max=100.0),
    minimum_samples: int = typer.Option(10, "--minimum-samples", min=1),
    minimum_coverage: float = typer.Option(0.8, "--minimum-coverage", min=0.0, max=1.0),
    max_query_points: int = typer.Option(10000, "--max-query-points", min=1),
) -> None:
    try:
        provider = _make_provider(
            prometheus_url,
            prometheus_auth_header,
            prometheus_header,
            verify_tls,
            timeout_seconds,
            max_response_bytes,
        )
        batch = analyze_ebpf_llc_trend(
            provider=provider,
            target_port=target_port,
            match_labels=_parse_match_labels(match_label),
            baseline_start=_parse_rfc3339(baseline_start, "--baseline-start"),
            baseline_end=_parse_rfc3339(baseline_end, "--baseline-end"),
            comparison_start=_parse_rfc3339(comparison_start, "--comparison-start"),
            comparison_end=_parse_rfc3339(comparison_end, "--comparison-end"),
            step_seconds=step_seconds,
            rate_window_seconds=rate_window_seconds,
            percentile_value=percentile_value,
            minimum_samples=minimum_samples,
            minimum_coverage=minimum_coverage,
            max_points=max_query_points,
            max_targets=max_targets,
            host=host,
            namespace=namespace,
        )
        _emit_scenario(batch, formatter)
    except (
        AmbiguousHostTarget,
        HostIdentityError,
        HostInventoryLimitExceeded,
        HostTargetNotFound,
        PrometheusReadError,
        ValueError,
    ) as error:
        typer.echo("error: {}".format(error), err=True)
        raise typer.Exit(code=2)
    if _scenario_exit_code(batch):
        raise typer.Exit(code=1)
