# Linux Host Commands from Docker

This guide runs KRR-X's Linux-host CPU/memory recommendations and
evidence-only performance analysis from the repository Docker image. Host
commands read existing node-exporter, PCP, or eBPF exporter metrics from a
Prometheus-compatible endpoint; they do not need a Kubernetes configuration.
The eBPF commands accept `--namespace` to filter Prometheus
`kube_pod_info`; this does not load a kubeconfig or call the Kubernetes API.

For `host analyze` scenarios, output semantics, metric coverage, query bounds,
and options, see [Linux host performance analysis](linux-host-performance-analysis.md).
For low-level node-exporter `perf` scenarios and collector enablement, see
[Node-exporter perf analysis](node-exporter-perf-analysis.md).
For PCP/eBPF scenarios, exporter prerequisites, Service-versus-target ports,
and direct `/metrics` checks, see
[PCP and eBPF host analysis](pcp-ebpf-host-analysis.md).

## Build the image

From the KRR-X repository root, build the image with the repository Dockerfile:

```sh
docker build --tag krr-x:local .
```

## Analyze all matching hosts

On Linux Docker Engine, use `--network host` when Prometheus is reachable from
the host network. Omit `--host` to discover every `node_uname_info` target
visible to the selected endpoint:

```sh
docker run --rm --network host \
  krr-x:local \
  python krr.py host recommend \
  --prometheus-url http://prometheus.example.org:9090
```

All-host mode analyzes targets sequentially and prints a Rich table using the
same general presentation style as KRR's Kubernetes table formatter, with
host-specific CPU and memory columns. The table shows the host, observed p95
and current capacity, any calculated capacity recommendation, data coverage,
and per-target errors. Missing samples are not treated as zero usage.

The inventory is limited to 64 target series by default. If it exceeds that
limit, KRR-X stops instead of silently omitting hosts. Narrow a centralized
Prometheus inventory with an exact label, or raise the cap up to 256:

```sh
docker run --rm --network host \
  krr-x:local \
  python krr.py host recommend \
  --prometheus-url http://prometheus.example.org:9090 \
  --match-label cluster=example \
  --max-targets 100
```

`--match-label` applies to both inventory and per-host queries. If multiple
Prometheus target series still resolve to one host, that row is marked
ambiguous; KRR-X does not silently choose one job or instance.

## Analyze one host

Supply `--host` to limit analysis to one hostname or IP. Single-host output
remains versioned JSON by default. Add `--formatter table` for a one-row table:

```sh
docker run --rm --network host \
  krr-x:local \
  python krr.py host recommend \
  --prometheus-url http://prometheus.example.org:9090 \
  --host worker-01 \
  --formatter table
```

## Analyze system-performance evidence

Choose a focused scenario based on the question. `cpu-scheduling` correlates
scheduler waiting with CPU PSI and utilization context; use it when host
latency or throughput suggests runnable-task delay. `memory-pressure`
correlates memory PSI with available-memory context and vmstat reclaim, fault,
swap, and OOM activity; use it when investigating host memory stalls or
reclaim:

```sh
docker run --rm --network host \
  krr-x:local \
  python krr.py host analyze cpu-scheduling \
  --prometheus-url http://prometheus.example.org:9090 \
  --window-days 5

docker run --rm --network host \
  krr-x:local \
  python krr.py host analyze memory-pressure \
  --prometheus-url http://prometheus.example.org:9090 \
  --window-days 5
```

Each command defaults to one focused table per host and shows only its
scenario's context, signal state, coverage, and data gaps. `+N/M` in event
columns means positive query intervals, not an event total. Missing or
ambiguous signals remain explicit and are never treated as zero. Use
`--host worker-01` to limit analysis to one host; omit `--host` for a bounded,
sequential inventory run with one row per normalized host. This is not a
cross-host aggregate.

Use `krr.py host analyze --help` to see each command's purpose and use cases.
The broader `all` scenario is explicit and reports both scenario families
together; prefer a focused command to avoid unrelated evidence.

`--formatter json` emits a versioned `1.1` report with the selected
`analysis_scenario`. A focused report contains only the selected scenario's
signals and context. With `--host` it is a single report; without it, the
result is a batch with one report or explicit error per host. `table` is the
default formatter.

```sh
docker run --rm --network host \
  krr-x:local \
  python krr.py host analyze memory-pressure \
  --prometheus-url http://prometheus.example.org:9090 \
  --window-days 5 \
  --formatter json > host-performance.json
```

Without `--host`, the default inventory cap is 64 raw series (maximum 256);
exceeding it fails rather than silently truncating. Including the inventory
GET, the all-target request bounds are `1 + 8N` for `cpu-scheduling`,
`1 + 6N` for `memory-pressure`, and `1 + 11N` for `all`, where `N` is the
inventory series count. A separate inventory preflight adds one GET. Host
queries run sequentially. These are client-side bounds, not measured
server-side query-cost guarantees.

Each scenario defaults to a 14-day window, 300-second query step and rate
window, p95, at least 100 samples, and 80% coverage. The command caps each
range query at 10,000 points, each response at 16 MiB, and each request at 20
seconds. Adjust the bounded analysis with `--window-days`, `--step-seconds`,
`--rate-window-seconds`, `--percentile`, `--minimum-samples`,
`--minimum-coverage`, `--max-query-points`, `--max-response-bytes`, or
`--timeout-seconds` only to match the analysis you intend to run. Use
`--match-label name=value` to filter or disambiguate a centralized inventory.
If any target fails, the command prints its row and exits non-zero after the
table or JSON document.

## Check node-exporter perf data

The image defaults to the Kubernetes `simple` command, so explicitly provide
the host subcommand after the image name:

```sh
docker run --rm --network host \
  krr-x:local \
  python krr.py host perf status \
  --prometheus-url http://prometheus.example.org:9090
```

The `status` command checks collector success and supported event-family
presence. Use `scheduler-pressure`, `page-fault-pressure`, or `hardware-trend`
for focused analysis; see [Node-exporter perf analysis](node-exporter-perf-analysis.md)
for use cases, all CLI options, Prometheus checks, and node-exporter flags.

## Check PCP and eBPF exporter data

These commands read metrics from Prometheus; they do not curl an exporter or
change its configuration. On Linux Docker Engine, `--network host` lets the
container use a Prometheus URL reachable from the host network. Use a URL
reachable from inside the container on other Docker platforms.

```sh
docker run --rm --network host \
  krr-x:local \
  python krr.py host pcp status \
  --prometheus-url http://prometheus.example.org:9090

docker run --rm --network host \
  krr-x:local \
  python krr.py host pcp io-pressure \
  --prometheus-url http://prometheus.example.org:9090 \
  --window-minutes 30

docker run --rm --network host \
  krr-x:local \
  python krr.py host ebpf status \
  --prometheus-url http://prometheus.example.org:9090 \
  --namespace metrics

docker run --rm --network host \
  krr-x:local \
  python krr.py host ebpf block-io-latency \
  --prometheus-url http://prometheus.example.org:9090 \
  --namespace metrics \
  --target-port 9435
```

The eBPF namespace is required for Prometheus `kube_pod_info` pod-IP-to-node
mapping. `--target-port` must match the Prometheus `instance` port; it is not
necessarily the Kubernetes Service port. Use `--host` to select one target,
`--match-label name=value` to scope a centralized inventory, or
`--formatter json` for the complete schema `1.0` report.

See [PCP and eBPF host analysis](pcp-ebpf-host-analysis.md) for all subcommands,
metric semantics, port discovery, upstream configuration references, and
missing-versus-zero behavior.

## Capacity targets and data coverage

CPU and memory target utilization are unset by default. Without an explicit
target, the command reports observations but does not calculate a capacity
candidate. With a target, the candidate is compared to the current capacity in
both directions: `needs_capacity` means the candidate is higher,
`can_downsize` means it is lower, and `meets_target` means they are equal.
`reducible_capacity` reports the difference for a lower candidate. These are
advisory planning values; KRR-X does not change host or VM configuration.
The following example values are not defaults; append
`--cpu-target-utilization 0.70 --memory-target-utilization 0.80` to a command
only when those targets match your own policy.

The default lookback for `host recommend` is 14 days, with a 5-minute query
step and CPU rate window. The all-host table caption shows the effective
lookback and query resolutions. If the selected endpoint has a shorter
history, explicitly set `--window-days` to the history you intend to analyze;
KRR-X does not silently truncate the window or lower the minimum-sample/80%
coverage gates. A result below either gate is marked `insufficient_data`. The
default maximum is 10,000 points per range query, 16 MiB per API response, and
20 seconds per request. All-host mode issues one bounded inventory query and
up to seven read-only queries per resolved host, sequentially. These are
client-side limits, not a measurement or guarantee of Prometheus query cost.

The JSON report schema is `1.1`; compared with `1.0`, it adds the
`can_downsize` resource status and `reducible_capacity` amount. CPU candidates
are based on node-wide busy core-equivalents. Memory candidates use
`MemTotal - MemAvailable`, which includes reclaimable cache and is not
workload-scoped demand. Validate lower candidates against representative
peaks, service objectives, memory pressure, and workload-specific evidence
before changing an allocation.

The inventory scope is exactly the `node_uname_info` series visible to the
selected Prometheus endpoint. It does not claim to discover hosts that the
endpoint does not scrape. KRR-X uses read-only Prometheus GET requests; it
does not add an exporter or write metrics.

## Image command behavior

The image defines `CMD ["python", "krr.py", "simple"]` and no `ENTRYPOINT`.
Running the image without a command therefore starts the default Kubernetes
recommendation path, which may fail if no Kubernetes configuration is
available. Arguments after the image reference replace `CMD`, so the host
command must be specified explicitly as shown above.

The runtime image does not install the `krr` console script. Invoke the copied
application from its `/app` working directory with `python krr.py`; do not use
`krr host recommend`, `krr host analyze <scenario>`, `host recommend`,
`host analyze <scenario>`, or a standalone `--` as the command.
The image is intentionally minimal and omits common shell utilities such as
`ls` and `env`, so prefer the one-shot command instead of interactive shell
exploration.

## Networking and authentication

`--network host` is shown for Linux Docker Engine when the Prometheus URL is
reachable on the host network. Docker Desktop and bridge-network deployments
have different reachability rules; use a URL resolvable and reachable from
inside the container, or attach the container to the appropriate Docker
network. Host mode does not publish a port.

The URL may be provided with `PROMETHEUS_URL`. If authentication is required,
pass `PROMETHEUS_AUTH_HEADER` through a protected runtime environment or
secret mechanism. Do not place credentials in shell history, command-line
arguments, image layers, or documentation.
