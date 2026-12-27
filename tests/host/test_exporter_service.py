from datetime import datetime, timedelta, timezone

import pytest

from robusta_krr.host.exporter_metrics import EXPORTER_STATUS_METRICS
from robusta_krr.host.exporter_models import ExporterFamilyStatus
from robusta_krr.host.exporter_prometheus import ExporterTarget, HostExporterPrometheusProvider
from robusta_krr.host.exporter_service import analyze_ebpf_llc_trend, analyze_exporter_scenario, analyze_exporter_status
from robusta_krr.host.models import HostIdentity


def _target(exporter="ebpf"):
    port = 44322 if exporter == "pcp" else 9435
    return ExporterTarget(
        instance="192.0.2.10:{}".format(port),
        job="{}-job".format(exporter),
        labels={"instance": "192.0.2.10:{}".format(port), "job": "{}-job".format(exporter)},
        up=True,
        identity=HostIdentity(
            name="worker-a",
            kind="hostname",
            source_label="kube_pod_info.node" if exporter == "ebpf" else "hostname",
            aliases=["192.0.2.10"],
        ),
        identity_status="resolved",
    )


def _series(source_metric, labels, values):
    return {
        "metric": dict({"source_metric": source_metric}, **labels),
        "values": [[timestamp, str(value)] for timestamp, value in values],
    }


class StubProvider:
    def __init__(self, exporter="ebpf", series=None, family_rows=None, profiles=None):
        self.exporter = exporter
        self.targets = [_target(exporter)]
        self.series = list(series or [])
        self.family_rows = list(family_rows or [])
        self.profiles = list(profiles or [])
        self.last_inventory_series_count = 1
        self.prometheus_infos = ["counter naming annotation"]
        self.prometheus_warnings = []
        self.range_queries = []

    def inventory_targets(self, exporter, target_port, match_labels, max_targets, namespace=None):
        assert exporter == self.exporter
        return self.targets

    def select_targets(self, targets, host):
        return HostExporterPrometheusProvider.select_targets(targets, host)

    def query_family_inventory(self, metric_names, target_port, match_labels):
        return self.family_rows

    def query_configured_profiles(self, target_port, match_labels):
        return self.profiles

    def query_range(self, query, start, end, step_seconds, max_points):
        self.range_queries.append((query, start, end, step_seconds, max_points))
        return self.series


def _range():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return start, start + timedelta(minutes=3)


def test_pcp_io_pressure_reports_coincidence_without_device_attribution():
    start, end = _range()
    target = _target("pcp")
    provider = StubProvider(
        exporter="pcp",
        series=[
            _series(
                "io_psi_some_5m",
                {"instance": target.instance, "job": target.job, "instname": "5 minute"},
                [(0, 0), (60, 0.1), (120, 0.1), (180, 0)],
            ),
            _series(
                "disk_queue_rate",
                {
                    "instance": target.instance,
                    "job": target.job,
                    "device_name": "/dev/nvme0n1",
                },
                [(0, 0), (60, 0.2), (120, 0.1), (180, 0)],
            ),
            _series(
                "disk_read_rate",
                {
                    "instance": target.instance,
                    "job": target.job,
                    "device_name": "/dev/nvme0n1",
                },
                [(0, 1), (60, 2), (120, 3), (180, 4)],
            ),
        ],
    )

    batch = analyze_exporter_scenario(
        provider,
        "pcp",
        "io-pressure",
        44322,
        {},
        start,
        end,
        step_seconds=60,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=0.5,
        max_points=10,
        host="worker-a",
    )

    report = batch.results[0].report
    assert report.scenario.status == "evidence_coincident"
    assert report.scenario.coincident_interval_count == 2
    assert any(
        signal.labels.get("device_name") == "/dev/nvme0n1"
        for signal in report.signals
        if signal.name == "disk_queue_rate"
    )
    assert "device" not in report.scenario.caveats[0].lower()
    assert any("not attributed" in caveat for caveat in report.scenario.caveats)
    assert any("raw values and counter rates are not converted or thresholded" in caveat for caveat in report.caveats)
    assert report.prometheus_infos == ["counter naming annotation"]


@pytest.mark.parametrize(
    "series, expected_status",
    [
        ([], "metrics_unavailable"),
        (
            [
                _series(
                    "io_psi_some_5m",
                    {"instance": "192.0.2.10:44322", "job": "pcp-job", "instname": "5 minute"},
                    [(0, 0), (60, 0), (120, 0), (180, 0)],
                ),
                _series(
                    "disk_queue_rate",
                    {
                        "instance": "192.0.2.10:44322",
                        "job": "pcp-job",
                        "device_name": "/dev/nvme0n1",
                    },
                    [(0, 0), (60, 0), (120, 0), (180, 0)],
                ),
            ],
            "no_activity_observed",
        ),
    ],
)
def test_pcp_missing_metrics_and_measured_zero_are_distinct(series, expected_status):
    start, end = _range()
    batch = analyze_exporter_scenario(
        StubProvider("pcp", series=series),
        "pcp",
        "io-pressure",
        44322,
        {},
        start,
        end,
        step_seconds=60,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=0.5,
        max_points=10,
        host="worker-a",
    )

    assert batch.results[0].report.scenario.status == expected_status


def test_ebpf_histogram_report_keeps_device_operation_and_event_rate():
    start, end = _range()
    target = _target()
    labels = {
        "instance": target.instance,
        "job": target.job,
        "device": "nvme0n1",
        "operation": "read",
    }
    batch = analyze_exporter_scenario(
        StubProvider(
            series=[
                _series("block_io_p95", labels, [(0, 0.001), (60, 0.002), (120, 0.003), (180, 0.004)]),
                _series(
                    "block_io_events_per_second",
                    labels,
                    [(0, 0.2), (60, 0.3), (120, 0.1), (180, 0.2)],
                ),
            ]
        ),
        "ebpf",
        "block-io-latency",
        9435,
        {},
        start,
        end,
        step_seconds=60,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=0.5,
        max_points=10,
        host="worker-a",
        namespace="exporter-ns",
    )

    report = batch.results[0].report
    assert report.scenario.status == "activity_observed"
    quantile = next(signal for signal in report.signals if signal.name == "block_io_p95")
    assert quantile.metric_name == "ebpf_exporter_bio_latency_seconds_bucket"
    assert quantile.labels["device"] == "nvme0n1"
    assert quantile.labels["operation"] == "read"
    assert quantile.p95 is not None


def test_ebpf_histogram_missing_event_family_is_not_a_zero():
    start, end = _range()
    batch = analyze_exporter_scenario(
        StubProvider(series=[]),
        "ebpf",
        "block-io-latency",
        9435,
        {},
        start,
        end,
        step_seconds=60,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=0.5,
        max_points=10,
        host="worker-a",
        namespace="exporter-ns",
    )

    report = batch.results[0].report
    assert report.scenario.status == "metrics_unavailable"
    assert "block_io_events_per_second" in report.scenario.missing_signals


def test_llc_trend_matches_same_event_and_cpu_across_explicit_windows():
    baseline_start, baseline_end = _range()
    comparison_start = baseline_end + timedelta(minutes=5)
    comparison_end = comparison_start + timedelta(minutes=3)
    target = _target()

    class TrendProvider(StubProvider):
        def query_range(self, query, start, end, step_seconds, max_points):
            if start == baseline_start:
                return [
                    _series(
                        "llc_references_per_cpu",
                        {"instance": target.instance, "job": target.job, "cpu": "2"},
                        [(0, 10), (60, 11), (120, 12), (180, 13)],
                    )
                ]
            return [
                _series(
                    "llc_references_per_cpu",
                    {"instance": target.instance, "job": target.job, "cpu": "2"},
                    [(300, 20), (360, 22), (420, 24), (480, 26)],
                )
            ]

    batch = analyze_ebpf_llc_trend(
        TrendProvider(),
        9435,
        {},
        baseline_start,
        baseline_end,
        comparison_start,
        comparison_end,
        step_seconds=60,
        rate_window_seconds=300,
        minimum_samples=2,
        minimum_coverage=0.5,
        max_points=10,
        host="worker-a",
        namespace="exporter-ns",
    )

    report = batch.results[0].report
    signal = report.signals[0]
    assert report.analysis_scenario == "llc-trend"
    assert signal.labels["cpu"] == "2"
    assert signal.baseline_p95 == pytest.approx(12.85)
    assert signal.comparison_p95 == pytest.approx(25.7)
    assert signal.change_percent == pytest.approx(100.0)
    assert report.scenario.status == "activity_observed"


def test_exporter_status_preserves_family_missing_state_and_live_profile_names():
    target = _target()
    family_names = EXPORTER_STATUS_METRICS["ebpf"]
    family_rows = [
        {
            "metric": {
                "source_metric": family_names[0],
                "instance": target.instance,
                "job": target.job,
            },
            "value": [1, "4"],
        }
    ]
    provider = StubProvider(
        family_rows=family_rows,
        profiles=[
            {
                "metric": {
                    "instance": target.instance,
                    "job": target.job,
                    "name": "biolatency",
                }
            }
        ],
    )

    report = (
        analyze_exporter_status(
            provider,
            "ebpf",
            9435,
            {},
            max_targets=8,
            checked_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            host="worker-a",
            namespace="exporter-ns",
        )
        .results[0]
        .report
    )

    assert report.status == "partial"
    assert report.families[family_names[0]].status == "available"
    assert report.families[family_names[1]].status == "missing"
    assert report.configured_profiles == ["biolatency"]
    assert any("do not prove" in caveat for caveat in report.caveats)
    assert isinstance(report.families[family_names[0]], ExporterFamilyStatus)
