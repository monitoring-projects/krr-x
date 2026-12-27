# PCP and eBPF Exporter Host Analysis

KRR-X adds separate, read-only host-analysis commands for metrics exposed by
Performance Co-Pilot (PCP) and `ebpf_exporter`. These commands depend on the
respective exporter being configured, scraped by Prometheus, and exporting the
metric families required by the selected scenario. They do not install,
configure, or start either exporter.

This is distinct from `host perf`, which uses node-exporter’s optional `perf`
collector. See [Node-exporter perf analysis](node-exporter-perf-analysis.md)
for its event allow-lists and enablement flags.

## Scope

| Question | Answer |
| --- | --- |
| What | Host-wide I/O-pressure context from PCP and probe-boundary latency or counter evidence from `ebpf_exporter`. |
| Why | Correlate specific kernel/exporter signals instead of presenting an unfiltered metric browser. |
| Where | Metrics are read from a Prometheus-compatible HTTP API. Direct `/metrics` access is an optional exporter check. |
| Which | `host pcp` and `host ebpf`; see the scenario table below. |
| Who | An operator with read access to Prometheus and, for direct endpoint checks, network access to the exporter Service or pod. |
| When | After confirming the exporter target is up and the required metric families are present. |
| How | KRR-X issues bounded Prometheus GET requests, preserves host/device/event labels, and reports missing, ambiguous, zero, and insufficient evidence distinctly. |

### Deployment

```mermaid
flowchart LR
  subgraph Node["Linux node"]
    PCP["PCP PMDAs and pmproxy"]
    EBPF["ebpf_exporter and selected BPF configs"]
  end
  KSM["kube-state-metrics<br/>kube_pod_info"]
  PROM["Prometheus"]
  KRR["KRR-X<br/>host pcp / host ebpf"]
  PCP -->|"/metrics via pmproxy :44322"| PROM
  EBPF -->|"/metrics via exporter :9435"| PROM
  KSM --> PROM
  KRR -->|"read-only query API"| PROM
```

### Data flow

```mermaid
flowchart LR
  M["Exporter metric families"] --> P["Prometheus scrape and label set"]
  P --> H["Bounded target-health and metric queries"]
  H -->|PCP labels or instance fallback| I["Normalized host identity"]
  H -->|eBPF instance IP| J["Unique kube_pod_info pod_ip to node join"]
  I --> A["Scenario evidence and data-quality states"]
  J --> A
  A --> O["Focused table or schema 1.0 JSON"]
```

### Matched-window LLC trend

```mermaid
sequenceDiagram
  actor Operator
  participant KRR as KRR-X
  participant Prom as Prometheus
  Operator->>KRR: Supply baseline and comparison windows
  KRR->>Prom: Query raw LLC rates in baseline
  Prom-->>KRR: Event and CPU labeled series
  KRR->>Prom: Query same rates in comparison
  Prom-->>KRR: Event and CPU labeled series
  KRR->>KRR: Match same event and CPU; compare p95 and coverage
  KRR-->>Operator: Report raw per-CPU change, no cross-event ratio
```

KRR-X does not call the Kubernetes API. For eBPF, `--namespace` scopes the
Prometheus `kube_pod_info` query; the scrape target's `instance` host must
identify the exporter pod IP so it can be joined uniquely to `pod_ip`. A
Service ClusterIP or DNS name in `instance` cannot be resolved by this
pod-IP-to-node mapping.

## Choose a scenario

| Command | Evidence question | Important boundary |
| --- | --- | --- |
| `host pcp status` | Is the PCP target up, and which supported PCP families are present? | Missing families are unavailable evidence, not zero. |
| `host pcp io-pressure` | Does host-wide I/O PSI coincide with per-device average-queue and read/write/in-flight activity context? | Coincidence is not device attribution or proof of a storage bottleneck. PCP units stay raw when metadata does not specify them. |
| `host ebpf status` | Which supported eBPF families and configured profile names are visible? | A configured profile name does not prove that each BPF program attached. |
| `host ebpf block-io-latency` | What are block request issue-to-completion latency and event-rate distributions by device and operation? | Not application I/O latency. |
| `host ebpf reclaim-latency` | What is the duration and rate of instrumented `shrink_node` calls? | Kernel-function duration, not process-attributed reclaim stall time. |
| `host ebpf cephfs-latency` | What latency is observed at the instrumented CephFS kernel-operation boundary? | Not end-to-end CephFS or application latency. |
| `host ebpf tcp-listener-pressure` | What accept-queue wait and SYN-backlog-size distributions are observed? | Accept wait is not request-processing time; backlog size is not retransmission count. |
| `host ebpf llc-trend` | How did one raw LLC event rate change for the same CPU between two matched windows? | Architecture-dependent and unscaled; no hit ratio, IPC, or efficiency is derived. |

Histogram scenarios use reset-safe rates on bucket and count counters before
calculating the requested quantile. Reports retain exporter target and event
labels; unlike hosts or devices are not combined into a fleet percentile.

## Exporter endpoints and ports

Discover the Service name, namespace, Service port, and target port from the
active deployment. Do not assume a Service port equals the Prometheus scrape
port.

| Exporter | Metrics endpoint | Typical listener | KRR `--target-port` |
| --- | --- | --- | --- |
| PCP | `pmproxy` `/metrics` | `44322` | Defaults to `44322`; match the port in Prometheus `instance`. |
| eBPF | `ebpf_exporter` `/metrics` | Pod listener defaults to `9435`; the Kubernetes Service port is chart-defined (one chart maps Service port `80` to target port `9435`). | Defaults to `9435`; match the Prometheus `instance` port and retain the exporter pod IP for identity mapping. |

Use the actual Service values for your deployment:

```sh
PCP_NAMESPACE=observability
PCP_SERVICE=pcp-metrics
EBPF_NAMESPACE=metrics
EBPF_SERVICE=ebpf-exporter

kubectl -n "$PCP_NAMESPACE" get svc "$PCP_SERVICE" -o wide
kubectl -n "$PCP_NAMESPACE" get svc "$PCP_SERVICE" \
  -o jsonpath='{range .spec.ports[*]}{.name}{" service="}{.port}{" target="}{.targetPort}{"\n"}{end}'
kubectl -n "$EBPF_NAMESPACE" get svc "$EBPF_SERVICE" -o wide
kubectl -n "$EBPF_NAMESPACE" get svc "$EBPF_SERVICE" \
  -o jsonpath='{range .spec.ports[*]}{.name}{" service="}{.port}{" target="}{.targetPort}{"\n"}{end}'
```

The namespace and Service names above are examples. From a shell with
Kubernetes Service DNS and routing, query the Service address and its
discovered Service port:

```sh
PCP_SERVICE_PORT=44322
EBPF_SERVICE_PORT=80 # Example only; inspect the installed Service.

curl -fsS "http://${PCP_SERVICE}.${PCP_NAMESPACE}.svc:${PCP_SERVICE_PORT}/metrics" \
  | grep -E '^(kernel_all_pressure_io_some_avg|disk_dev_aveq)(\{| )'
curl -fsS "http://${EBPF_SERVICE}.${EBPF_NAMESPACE}.svc:${EBPF_SERVICE_PORT}/metrics" \
  | grep -E '^(ebpf_exporter_(bio_latency_seconds|shrink_node_latency_seconds|cephfs_latency_seconds|accept_latency_seconds|tcp_syn_backlog|llc_references_total|llc_misses_total))'
```

From a node, direct access is possible only when the endpoint is routable and
listening on that node address. For example, a PCP host-network endpoint may
be checked at `<node-address>:44322`; an eBPF pod endpoint may be checked at
`<pod-IP>:9435`. Replace these documentation-only addresses with values from
the live deployment:

```sh
PCP_NODE_ADDRESS=192.0.2.10 # Replace with the PCP node address.
EBPF_POD_IP=192.0.2.11      # Replace with the eBPF exporter pod IP.

curl -fsS "http://${PCP_NODE_ADDRESS}:44322/metrics" \
  | grep -E '^(kernel_all_pressure_io_some_avg|disk_dev_aveq)(\{| )'
curl -fsS "http://${EBPF_POD_IP}:9435/metrics" \
  | grep -E '^ebpf_exporter_bio_latency_seconds'
```

If the node shell cannot route to a ClusterIP or pod network, do not interpret
that as exporter failure: use Prometheus for scraped data or run the check from
a network that can reach the Service.

KRR-X queries Prometheus rather than curling exporter Services. Example
Prometheus API checks:

```sh
PROMETHEUS_URL=http://prometheus.example.org:9090

curl -fsS -G "$PROMETHEUS_URL/api/v1/query" \
  --data-urlencode 'query=up{instance=~".*:44322"}'
curl -fsS -G "$PROMETHEUS_URL/api/v1/query" \
  --data-urlencode 'query=kernel_all_pressure_io_some_avg'
curl -fsS -G "$PROMETHEUS_URL/api/v1/query" \
  --data-urlencode 'query=ebpf_exporter_enabled_configs{instance=~".*:9435"}'
curl -fsS -G "$PROMETHEUS_URL/api/v1/query" \
  --data-urlencode 'query=histogram_quantile(0.95, rate(ebpf_exporter_bio_latency_seconds_bucket[5m]))'
curl -fsS -G "$PROMETHEUS_URL/api/v1/query" \
  --data-urlencode 'query=kube_pod_info{namespace="metrics"}'
```

Adjust the `up` matcher to the target port actually shown by Prometheus. For
eBPF, the `instance` value must also retain the exporter pod IP for the
`kube_pod_info.pod_ip` join. When validating coverage, query the exact family
used by the scenario; a successful scrape or configured profile alone does
not prove that every required family is present.

## Enable the required exporter metrics

These are exporter-side configuration changes, separate from running KRR-X.
Follow the deployed exporter/chart version and operator change process; do not
enable broad privileged access just to make a metric appear.

### PCP

PCP collects through PMDAs (Performance Metric Domain Agents). For chart
deployments that use `PCP_DOMAIN_AGENTS`, add only the agents needed by the
selected metric families and keep `pmcd`/`pmproxy` running for `/metrics`.
Example values for a chart exposing these settings:

```yaml
env:
  PCP_SERVICES: "pmcd,pmproxy"
  PCP_DOMAIN_AGENTS: "proc,mem,cpu,disk"
```

Agent names and values are chart/image-specific. Check PCP names and values
inside the PCP environment before changing its configuration:

```sh
pminfo -f kernel.all.pressure.io.some.avg
pminfo -f disk.dev.aveq
```

Then confirm `kernel_all_pressure_io_some_avg` and `disk_dev_aveq` at
`/metrics` and in Prometheus. The PCP command does not infer missing units or
convert them into a common scale.

### eBPF exporter

`ebpf_exporter` loads the configurations selected by `--config.names`; each
configuration defines the attached probes and exported metric families. For
the downstream example configurations, the scenarios map as follows:

| Scenario | Example config name(s) | Families KRR-X checks |
| --- | --- | --- |
| Block I/O | `biolatency` | `ebpf_exporter_bio_latency_seconds_*` |
| Reclaim | `shrinklat` | `ebpf_exporter_shrink_node_latency_seconds_*` |
| CephFS | `cephfs-dist` | `ebpf_exporter_cephfs_latency_seconds_*` |
| Listener pressure | `accept-latency`, `tcp-syn-backlog` | `ebpf_exporter_accept_latency_seconds_*`, `ebpf_exporter_tcp_syn_backlog_*` |
| LLC trend | `llcstat` | `ebpf_exporter_llc_references_total`, `ebpf_exporter_llc_misses_total` |

For example, in a chart that passes `--config.names` as an argument:

```yaml
args:
  - --config.names
  - biolatency,shrinklat,cephfs-dist,accept-latency,tcp-syn-backlog,llcstat
```

Use names and flags supported by the installed exporter version. Kernel
version, tracepoint/kprobe availability, PMU support, and exporter privileges
can affect whether a configured program attaches and emits samples. The
`status` command reports configured profile names and observed families; it
does not claim profile-specific attachment. `llcstat` availability is
architecture-dependent. Do not assume chart values match the running
DaemonSet: verify the live arguments, `host ebpf status`, and the actual
Prometheus families before relying on a scenario.

### Node-exporter perf is separate

The commands on this page do not use node-exporter. For `host perf
scheduler-pressure`, `page-fault-pressure`, and `hardware-trend`, see
[Node-exporter perf analysis](node-exporter-perf-analysis.md), which documents
the `perf` collector flags, allow-listed events, and required PSI/schedstat/
vmstat corroboration.

## Run the commands

From the repository root, `--prometheus-url` is required unless
`PROMETHEUS_URL` is set. Use `--host` for one target; omit it for the bounded
inventory (64 targets by default, maximum 256). The default output is a
focused table; `--formatter json` emits schema `1.0`.

```sh
python krr.py host pcp status \
  --prometheus-url http://prometheus.example.org:9090

python krr.py host pcp io-pressure \
  --prometheus-url http://prometheus.example.org:9090 \
  --window-minutes 30 \
  --step-seconds 60 \
  --rate-window-seconds 300

python krr.py host ebpf status \
  --prometheus-url http://prometheus.example.org:9090 \
  --namespace metrics

python krr.py host ebpf block-io-latency \
  --prometheus-url http://prometheus.example.org:9090 \
  --namespace metrics \
  --target-port 9435
```

The eBPF `--namespace` value is the exporter pod namespace used to filter
`kube_pod_info`; it is not a KRR Kubernetes API context. Match
`--target-port` to the Prometheus `instance` target port, not automatically to
the Kubernetes Service port. Repeat `--match-label name=value` to scope a
centralized Prometheus target inventory.
The `--max-targets` cap also bounds `kube_pod_info` rows in that namespace; if
it contains more rows than the cap, mapping fails rather than silently
truncating. Prefer a namespace dedicated to the exporter or raise the cap
intentionally, up to 256.

Use `host ebpf reclaim-latency`, `cephfs-latency`, or
`tcp-listener-pressure` for those scenarios. `llc-trend` requires two explicit,
non-overlapping, timezone-qualified windows:

```sh
python krr.py host ebpf llc-trend \
  --prometheus-url http://prometheus.example.org:9090 \
  --namespace metrics \
  --baseline-start 2025-01-01T00:00:00Z \
  --baseline-end 2025-01-01T00:30:00Z \
  --comparison-start 2025-01-02T00:00:00Z \
  --comparison-end 2025-01-02T00:30:00Z
```

The scenario defaults are a 30-minute window, 60-second step, 300-second
counter-rate window, p95, at least 10 samples, and 80% coverage. Each range
query is capped at 10,000 points; requests default to 20 seconds and 16 MiB.
An all-target scenario makes one bounded range query across the selected
exporter targets and returns a separate row for each target, including explicit
down or unmapped results; it is not a cross-host aggregate. The default target
limit is 64 (maximum 256). Filter or raise `--max-targets` only when the
broader inventory is intentional.

When Prometheus requires authentication, use `PROMETHEUS_AUTH_HEADER` through
an approved secret mechanism rather than placing credentials in shell history
or command-line arguments.

For Docker invocation, network selection, and the image's command behavior,
see [Linux host commands from Docker](linux-host-docker-usage.md).

## Interpretation and limitations

- Exporter dependency is explicit: a missing family means unavailable
  evidence, not zero activity. A valid zero-valued series remains distinct.
- PCP metric units may be unspecified. KRR-X preserves the returned values and
  avoids unverified conversions or thresholds.
- eBPF histograms describe their instrumented kernel boundary. They do not by
  themselves identify an application or establish a cause.
- LLC rates are raw, per-CPU event rates. Do not derive IPC, cache-hit
  percentage, or efficiency from these unscaled counters.
- Matching signals in a host time window is correlation, not causal proof.
- KRR-X commands make bounded, read-only Prometheus queries and exit; they do
  not change exporters, scrape configuration, host settings, or workloads.
  Exporter PMDA/configuration changes remain separate operator actions.

## References

- [Performance Co-Pilot](https://github.com/performancecopilot/pcp)
- [PCP documentation](https://pcp.io/docs/)
- [PCP Helm chart examples](https://github.com/performancecopilot/helm-charts)
- [`ebpf-exporter` downstream branch](https://github.com/monitoring-projects/ebpf-exporter/tree/downstream)
- [eBPF block-I/O histogram example](https://github.com/monitoring-projects/ebpf-exporter/blob/downstream/examples/biolatency.yaml)
- [eBPF CephFS histogram example](https://github.com/monitoring-projects/ebpf-exporter/blob/downstream/examples/cephfs-dist.yaml)
- [eBPF shrink-node histogram example](https://github.com/monitoring-projects/ebpf-exporter/blob/downstream/examples/shrinklat.yaml)
- [eBPF accept-latency example](https://github.com/monitoring-projects/ebpf-exporter/blob/downstream/examples/accept-latency.yaml)
- [eBPF LLC event example](https://github.com/monitoring-projects/ebpf-exporter/blob/downstream/examples/llcstat.yaml)
- [Node-exporter perf collector source](https://github.com/prometheus/node_exporter/blob/v1.9.1/collector/perf_linux.go)
