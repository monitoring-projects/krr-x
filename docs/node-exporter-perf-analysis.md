# Node-exporter Perf Analysis

`krr host perf` provides focused, host-wide investigations using node-exporter
`perf` counters and corroborating Linux metrics. It is read-only: it queries a
Prometheus-compatible endpoint and does not change the exporter, host, or
Prometheus configuration.

Use `host recommend` for capacity-planning observations and `host analyze` for
broader CPU-scheduling or memory-pressure evidence. Use `host perf` when the
question specifically needs low-level per-CPU perf counters.

## Choose a command

| Command | Evidence question | Useful when |
| --- | --- | --- |
| `status` | Is the perf collector succeeding, and which supported event families are present? | Before interpreting a scenario or after changing exporter configuration |
| `scheduler-pressure` | Do per-CPU migrations coincide with scheduler wait and CPU PSI? | Host latency or throughput suggests runnable delay or CPU-placement churn |
| `page-fault-pressure` | Do perf major faults coincide with vmstat major faults and memory PSI? | Investigating host stalls that may involve backing-file page-ins |
| `hardware-trend` | How did the same per-CPU hardware event rate change between two windows? | Comparing matched workload phases on the same host and exporter configuration |

Context-switch rates support scheduler interpretation; minor faults provide
mapping-churn context. Neither replaces the required migration or major-fault
correlations.

## Metrics and interpretation

The `perf` collector exports cumulative, system-wide counters labelled by
logical CPU. KRR-X applies reset-safe Prometheus `rate()` queries and reports
per-second rates; these counters do not identify a process, container, or
application.

The selected perf families are:

| Investigation | Perf families |
| --- | --- |
| Scheduler | `node_perf_cpu_migrations_total`, `node_perf_context_switches_total` |
| Page faults | `node_perf_major_faults_total`, `node_perf_minor_faults_total` |
| Hardware trend | `node_perf_instructions_total`, `node_perf_cache_refs_total`, `node_perf_cache_misses_total`, `node_perf_branch_instructions_total`, `node_perf_branch_misses_total` |

The scenarios also use standard host metrics:

| Scenario | Corroborating families |
| --- | --- |
| `scheduler-pressure` | `node_schedstat_waiting_seconds_total`, `node_pressure_cpu_waiting_seconds_total` |
| `page-fault-pressure` | `node_vmstat_pgmajfault`, `node_pressure_memory_waiting_seconds_total`, `node_pressure_memory_stalled_seconds_total` |

`scheduler-pressure` counts coincident samples only when migration rate,
schedstat wait, and CPU PSI are all positive at the same CPU and timestamp.
`page-fault-pressure` requires perf major faults, vmstat major faults, and at
least one available memory-PSI signal to be positive at the same timestamp.
Coincidence is corroborating evidence, not proof of causality.

### PMU limitations

The documented `node_exporter` v1.9.1 collector emits event values but not PMU
`time_enabled` or `time_running`, and its standard events are opened
independently. Event values can therefore be unscaled or multiplexed
differently. KRR-X intentionally does not derive IPC/CPI, cycles-per-
instruction, cache-hit rates, branch-miss ratios, or other cross-event
efficiency scores. Cache names ending in `hits_total` can encode accesses, not
hits.

`hardware-trend` compares the same event across two explicit, non-overlapping
windows, using CPU labels present in both windows. It reports same-event
percentile-rate changes only. Select windows representing comparable workload
phases on the same host with unchanged exporter configuration; the result is a
trend, not a normalized efficiency or causal diagnosis.

## Enable node-exporter perf metrics

The `perf` collector is disabled by default upstream. The flag examples below
target node-exporter v1.9.1; check `node_exporter --version` and
`node_exporter --help` before applying them to another version. Add the
arguments to the node-exporter service or chart configuration, not to KRR-X.

For scheduler and page-fault scenarios only, enable the software events with an
explicit allow-list:

```sh
node_exporter \
  --collector.perf \
  --collector.perf.disable-hardware-profilers \
  --collector.perf.disable-cache-profilers \
  --collector.perf.software-profilers=ContextSwitch \
  --collector.perf.software-profilers=CpuMigration \
  --collector.perf.software-profilers=MinorFault \
  --collector.perf.software-profilers=MajorFault
```

For all four KRR-X perf commands, use this allow-list instead. It leaves
hardware profiling enabled and adds the five events used by `hardware-trend`:

```sh
node_exporter \
  --collector.perf \
  --collector.perf.disable-cache-profilers \
  --collector.perf.software-profilers=ContextSwitch \
  --collector.perf.software-profilers=CpuMigration \
  --collector.perf.software-profilers=MinorFault \
  --collector.perf.software-profilers=MajorFault \
  --collector.perf.hardware-profilers=CpuInstr \
  --collector.perf.hardware-profilers=CacheRef \
  --collector.perf.hardware-profilers=CacheMisses \
  --collector.perf.hardware-profilers=BranchInstr \
  --collector.perf.hardware-profilers=BranchMisses
```

The `hardware-profilers` and `software-profilers` options are repeatable,
case-sensitive allow-lists. Use explicit names instead of accepting all
defaults; this avoids opening unused or unexported counters. Keep
`--collector.perf.disable-cache-profilers` when generic cache events are not
needed. It disables the separate generic cache profiler and does not disable
the `CacheRef` or `CacheMisses` hardware events above.

The analysis also needs the standard host collectors that expose schedstat,
PSI, and vmstat data. If those collectors are disabled, add
`--collector.schedstat`, `--collector.pressure`, and `--collector.vmstat`;
ensure any custom vmstat field allow-list includes `pgmajfault`. Confirm the
resulting metric families in Prometheus; upstream collector support alone does
not prove that a particular deployment exposes them.

System-wide perf access depends on the host kernel's perf policy, exporter
privileges, PMU availability, and virtualization exposing the counters.
`perf_event_paranoid` and exporter capabilities can affect collection; kernels
5.9 and newer support `CAP_PERFMON` for perf access checks. Follow the
least-privilege policy for the actual kernel and runtime. Do not use
`--privileged` or broad capabilities as a default workaround. KRR-X does not
modify sysctls, capabilities, or node-exporter settings.

Perf events are opened per CPU. The approximate event-file-descriptor and
series cost grows with the number of visible CPUs times the selected event
families. Keep the allow-list small, and check the exporter file-descriptor
limit and Prometheus series budget for the largest target.

## Verify the data

Check both collector health and actual family presence. For example, in the
Prometheus expression browser:

```promql
count by (job) (node_scrape_collector_success{collector="perf"})
count by (job) (node_perf_cpu_migrations_total)
count by (job) (node_perf_major_faults_total)
count by (job) (node_perf_instructions_total)
count by (job) (node_vmstat_pgmajfault)
count by (job) (node_schedstat_waiting_seconds_total)
count by (job) (node_pressure_cpu_waiting_seconds_total)
count by (job) (node_pressure_memory_waiting_seconds_total)
```

For `page-fault-pressure`, also check
`node_pressure_memory_stalled_seconds_total`. Collector success is not
sufficient by itself: an event family can be missing even when the collector
reports success. Kernel, PMU, or permissions can prevent selected events from
appearing. Missing data is unavailable evidence, not a zero counter.

Start with the CLI readiness report:

```sh
python krr.py host perf status \
  --prometheus-url http://127.0.0.1:9090 \
  --host worker-01
```

Review the reported family presence as well as collector success. A software-
only configuration will intentionally lack hardware families and is suitable
for the scheduler and page-fault scenarios, but not for `hardware-trend`.

## Run the scenarios

Run from the KRR-X repository root. `--prometheus-url` is required unless
`PROMETHEUS_URL` is set. `--host` is optional: omitting it analyzes a bounded
target inventory sequentially and prints one row per normalized host; it does
not calculate a cross-host aggregate. The default output is a focused table.
Use `--formatter json` for complete machine-readable detail; perf reports use
schema `1.0`.

```sh
python krr.py host perf scheduler-pressure \
  --prometheus-url http://127.0.0.1:9090 \
  --host worker-01 \
  --window-days 5

python krr.py host perf page-fault-pressure \
  --prometheus-url http://127.0.0.1:9090 \
  --host worker-01 \
  --window-days 5
```

Use repeated `--match-label name=value` options to scope a centralized
Prometheus inventory. Use `--cpu N` to restrict per-CPU counters to one logical
CPU; host-level PSI and vmstat evidence remain host-wide.

To compare the same hardware events across matched 12-hour phases:

```sh
python krr.py host perf hardware-trend \
  --prometheus-url http://127.0.0.1:9090 \
  --host worker-01 \
  --baseline-start 2026-01-01T00:00:00Z \
  --baseline-end 2026-01-01T12:00:00Z \
  --comparison-start 2026-01-02T00:00:00Z \
  --comparison-end 2026-01-02T12:00:00Z
```

The timestamps must include a timezone and the windows must not overlap. The
default 5-minute step yields at least 100 expected samples in each 12-hour
window. `--step-seconds`, `--rate-window-seconds`, `--percentile`,
`--minimum-samples`, and `--minimum-coverage` are available when a different
sampling plan is justified.

### Output and defaults

For `scheduler-pressure` and `page-fault-pressure`, `C/P` is the number of
coincident/positive samples, not a count of perf events. `Cov` is sample
coverage; `Perf p95` contains per-CPU perf rates; and `Gaps` summarizes
unavailable or insufficient inputs. In `hardware-trend`, `B/N` is the
baseline/current same-event p95 rate, `Delta%` is its change, `CPUs` counts
common CPU labels, and `Cov%` is baseline/comparison coverage. JSON contains
the full metric status and caveats. The `status` table's `OK` value is
collector success, `Families` is the present/checked count, and `Missing`
lists absent or ambiguous event families.

The pressure scenarios default to a 14-day window, 300-second step and rate
window, p95, at least 100 samples, and 80% coverage. `status` is an instant
check and does not need historical data. `hardware-trend` requires explicit
windows and defaults to the same step, rate window, percentile, sample count,
and coverage.

Without `--host`, the default target cap is 64 raw inventory series (maximum
256). Queries run sequentially. Including the inventory query, the client
issues at most `1 + 3N` GETs for `status` or either evidence scenario and
`1 + 4N` GETs for `hardware-trend`, where `N` is the raw inventory series
count. These are request-count bounds, not guarantees of server-side query
cost.

When Prometheus requires authentication, prefer `PROMETHEUS_AUTH_HEADER` or
another approved secret mechanism instead of placing credentials in shell
history or process arguments.

For Docker command syntax and network guidance, see
[Linux host commands from Docker](linux-host-docker-usage.md).

## References

- [node-exporter v1.9.1 perf collector source](https://github.com/prometheus/node_exporter/blob/v1.9.1/collector/perf_linux.go)
- [perf-utils v0.7.0](https://github.com/hodgesds/perf-utils/tree/v0.7.0)
- [Linux perf security documentation](https://docs.kernel.org/admin-guide/perf-security.html)
