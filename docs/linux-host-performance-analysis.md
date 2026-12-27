# Linux Host Performance Analysis

`krr host analyze` inspects host-wide CPU-scheduling and memory-pressure
evidence from metrics exposed by node-exporter. It is a read-only analysis
command; it does not size Kubernetes workloads, calculate host capacity
recommendations, change a host, or write to Prometheus.

For lower-level per-CPU perf counters, use the focused `krr host perf`
subcommands documented in [Node-exporter perf analysis](node-exporter-perf-analysis.md).
PCP- and eBPF-exporter-backed host scenarios are documented separately in
[PCP and eBPF host analysis](pcp-ebpf-host-analysis.md).

Host analysis does not require Kubernetes discovery. It queries a
Prometheus-compatible endpoint selected with `--prometheus-url` or
`PROMETHEUS_URL`.

## Choose a scenario

| Scenario | Evidence | Use it when |
| --- | --- | --- |
| `cpu-scheduling` | Scheduler waiting, CPU Pressure Stall Information (PSI), and busy-core context | Host latency or throughput suggests runnable-task delay |
| `memory-pressure` | Memory PSI, available-memory context, and vmstat reclaim, fault, swap, and OOM activity | Investigating host memory stalls, reclaim, swapping, or OOM activity |
| `all` | Both focused scenario families | A broader host-performance overview is needed and the additional output is useful |

Each focused command queries and prints only its selected scenario. Prefer a
focused scenario for routine investigation; `all` is explicit and returns
more evidence.

## Run an analysis

Run these commands from the repository root. The examples use a five-day
window; the default is 14 days.

```sh
python krr.py host analyze cpu-scheduling \
  --prometheus-url http://127.0.0.1:9090 \
  --window-days 5

python krr.py host analyze memory-pressure \
  --prometheus-url http://127.0.0.1:9090 \
  --window-days 5
```

To request both scenario families explicitly:

```sh
python krr.py host analyze all \
  --prometheus-url http://127.0.0.1:9090 \
  --window-days 5
```

Use `--host worker-01` to limit a command to one hostname or IP. Omitting
`--host` discovers matching `node_uname_info` targets at the selected endpoint,
analyzes them sequentially, and prints one result row per normalized host. It
does not merge different hosts into a cluster percentile or other
cross-host aggregate.

For a centralized Prometheus endpoint, repeat `--match-label name=value` to
filter or disambiguate targets. For example:

```sh
python krr.py host analyze cpu-scheduling \
  --prometheus-url http://prometheus.example.org:9090 \
  --match-label cluster=example \
  --window-days 5
```

The label filter applies to both inventory and per-host queries. Each label
name may be specified only once. Conflicting host identities or duplicate
target sources are reported rather than silently selected.

## Output

The default formatter is `table`, for both a single host and all-target mode.
Each row summarizes the selected scenario, its evidence state, coverage, and
any data gaps. Event columns formatted as `+N/M` count positive query intervals
out of valid intervals; they are not event totals.

Use `--formatter json` to capture the complete report:

```sh
python krr.py host analyze memory-pressure \
  --prometheus-url http://127.0.0.1:9090 \
  --window-days 5 \
  --formatter json > host-memory-pressure.json
```

JSON reports use schema `1.1` and identify the selected scenario in
`analysis_scenario`. A single-host invocation emits one report. Without
`--host`, JSON is a batch containing a report or an explicit error for each
inventory result. A focused report contains only its selected scenario's
signals and context; `all` includes both. All-target results with failed host
analyses remain visible and produce a non-zero exit status.

## Signals and interpretation

The analysis uses host-level node-exporter data. Metric families used by the
scenarios include:

| Scenario | Metric families |
| --- | --- |
| `cpu-scheduling` | `node_pressure_cpu_waiting_seconds_total`, `node_schedstat_waiting_seconds_total`, `node_cpu_seconds_total` |
| `memory-pressure` | `node_pressure_memory_waiting_seconds_total`, `node_pressure_memory_stalled_seconds_total`, `node_memory_MemTotal_bytes`, `node_memory_MemAvailable_bytes`, `node_vmstat_pgscan_direct`, `node_vmstat_pgsteal_direct`, `node_vmstat_pgmajfault`, `node_vmstat_pswpin`, `node_vmstat_pswpout`, `node_vmstat_oom_kill` |

Availability depends on the exporter, its collectors, and the selected
Prometheus endpoint. A missing metric is reported as missing, not as a
zero-valued signal. Coverage and minimum-sample requirements are retained; KRR
does not silently shorten the requested window or lower these gates.

Interpret the results as observations, not diagnoses:

- Node-wide metrics do not identify a process, container, or application.
- Signals occurring during the same intervals do not prove that one caused
  another.
- `MemTotal - MemAvailable`, when shown, is a host-capacity occupancy proxy,
  not process RSS or workload demand.
- The analysis does not apply severity thresholds, recommend remediation, or
  calculate a host capacity candidate.

Confirm a host-level observation with workload-scope or other subsystem
evidence before making an operational change.

## Bounds and defaults

Without `--host`, the CLI first queries the raw `node_uname_info` inventory.
The default `--max-targets` cap is 64 inventory series, and the maximum is
256. If the cap is exceeded, the command fails rather than silently omitting
targets. Queries for each target run sequentially.

For `N` raw inventory series, the maximum GET request counts, including the
inventory request, are:

| Scenario | Request bound |
| --- | --- |
| `cpu-scheduling` | `1 + 8N` |
| `memory-pressure` | `1 + 6N` |
| `all` | `1 + 11N` |

A separate inventory preflight adds one GET. These are client-side request
bounds, not measurements or guarantees of Prometheus server-side query cost.

| Option | Default | Purpose |
| --- | --- | --- |
| `--prometheus-url` | Required; `PROMETHEUS_URL` is supported | Prometheus-compatible base URL |
| `--host` | All matching targets | Limit the analysis to one hostname or IP |
| `--match-label` | None | Exact target label filter; repeat for different labels |
| `--formatter` | `table` | Choose `table` or `json` output |
| `--max-targets` | 64 (maximum 256) | Bound raw inventory series |
| `--window-days` | 14 | Historical analysis window |
| `--step-seconds` | 300 | Range-query resolution |
| `--rate-window-seconds` | 300 | Counter-rate interval |
| `--percentile` | 95 | Percentile for rate summaries |
| `--minimum-samples` | 100 | Minimum acceptable sample count |
| `--minimum-coverage` | 0.8 | Minimum fraction of expected points |
| `--max-query-points` | 10,000 | Point limit for each range query |
| `--max-response-bytes` | 16 MiB | Response-body limit per API request |
| `--timeout-seconds` | 20 | Request timeout |

TLS certificate verification is enabled by default; `--no-verify-tls` disables
it. Additional HTTP headers can be supplied with repeatable
`--prometheus-header name:value` options. When authentication is required,
`--prometheus-auth-header` is available, but prefer the
`PROMETHEUS_AUTH_HEADER` environment variable or an approved secret mechanism
to avoid exposing credentials in shell history or process arguments.

Choose a window supported by the endpoint's actual history. For example, a
five-day window at a 300-second step requires about 1,441 expected range
points. Increase `--max-query-points` when the chosen window and step require
it; keep the sample and coverage gates unchanged.

## Troubleshooting

- **No inventory results:** verify that the selected endpoint scrapes the
  intended node-exporter targets and exposes `node_uname_info`.
- **Too many inventory series:** narrow the inventory with exact
  `--match-label` filters or deliberately raise `--max-targets` up to 256.
- **Ambiguous target identity:** use labels to disambiguate the inventory;
  do not assume KRR can select the correct duplicate source.
- **Missing signals or low coverage:** inspect exporter metric availability
  and the endpoint's per-target history. Missing data is not zero, and a
  shorter configured retention period does not guarantee complete history for
  every target.
- **Too many query points:** choose an appropriate `--step-seconds` or raise
  `--max-query-points` for the intended window rather than silently reducing
  the requested history.

For Docker-specific build and run commands, including the image's explicit
command override and network guidance, see [Linux host commands from Docker](linux-host-docker-usage.md).
