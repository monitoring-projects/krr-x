# Linux Host Recommendations from Docker

This guide runs KRR-X's Linux-host CPU and memory analysis from the repository
Docker image. Host mode reads existing node-exporter metrics from a
Prometheus-compatible endpoint; it does not need a Kubernetes configuration.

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

To request JSON for all hosts, use `--formatter json` and redirect stdout on
the Docker host:

```sh
docker run --rm --network host \
  krr-x:local \
  python krr.py host recommend \
  --prometheus-url http://prometheus.example.org:9090 \
  --formatter json > host-recommendations.json
```

The all-host JSON document contains a result for each normalized host. A
per-host query or identity error remains in the result instead of removing
that host from the output. If any target fails, the command exits non-zero
after printing the table or JSON results.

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

The default lookback is 14 days, with a 5-minute query step and CPU rate
window. The all-host table caption shows the effective lookback and query
resolutions. If the selected endpoint has a shorter history, explicitly set
`--window-days` to the history you intend to analyze; KRR-X does not silently
truncate the window or lower the minimum-sample/80% coverage gates. A result
below either gate is marked `insufficient_data`. The default maximum is
10,000 points per range query, 16 MiB per API response, and 20 seconds per
request. All-host mode issues one bounded inventory query and up to seven
read-only queries per resolved host, sequentially. These are client-side
limits, not a measurement or guarantee of Prometheus query cost.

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
`krr host recommend`, `host recommend`, or a standalone `--` as the command.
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
