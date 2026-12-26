from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

from click.testing import Result
from typer.main import get_command
from typer.testing import CliRunner

from robusta_krr.core.models.config import Config
from robusta_krr.host import cli as host_cli
from robusta_krr.host.models import (
    HostIdentity,
    HostPerformanceBatch,
    HostPerformanceReport,
    HostPerformanceResult,
    HostRecommendationBatch,
    HostRecommendationResult,
    ResourceAssessment,
)
from robusta_krr.main import app

runner = CliRunner(mix_stderr=False)


def test_host_help_does_not_initialize_kubernetes(monkeypatch):
    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("host mode must not create a Kubernetes client")

    monkeypatch.setattr(Config, "get_kube_client", fail_if_called)
    result: Result = runner.invoke(app, ["host", "recommend", "--help"], terminal_width=200)

    assert result.exit_code == 0
    command = get_command(app).commands["host"].commands["recommend"]
    registered_options = {option for param in command.params for option in param.opts}
    host_option = next(param for param in command.params if "--host" in param.opts)
    assert not host_option.required
    assert "--cpu-target-utilization" in registered_options
    assert "--max-response-bytes" in registered_options
    assert "--formatter" in registered_options
    assert "--max-targets" in registered_options


def test_host_command_emits_versioned_json_without_kubernetes(monkeypatch):
    class FakeReport:
        def json(self, **_kwargs):
            return '{"schema_version":"1.1","resource_domain":"linux_host"}'

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("host mode must not create a Kubernetes client")

    monkeypatch.setattr(Config, "get_kube_client", fail_if_called)
    monkeypatch.setattr(host_cli, "PrometheusReadClient", FakeClient)
    monkeypatch.setattr(host_cli, "analyze_host", Mock(return_value=FakeReport()))

    result = runner.invoke(
        app,
        [
            "host",
            "recommend",
            "--prometheus-url",
            "http://metrics.example",
            "--host",
            "worker-a",
            "--cpu-target-utilization",
            "0.7",
            "--memory-target-utilization",
            "0.8",
        ],
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    assert '"schema_version":"1.1"' in result.stdout
    assert '"resource_domain":"linux_host"' in result.stdout


def test_omitting_host_defaults_to_table_and_uses_the_target_cap(monkeypatch):
    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

    batch = HostRecommendationBatch(
        inventory_series_count=1,
        result_count=1,
        results=[HostRecommendationResult(host="worker-a", status="ok")],
    )
    called = {}

    def fake_analyze_hosts(**kwargs):
        called.update(kwargs)
        return batch

    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("host mode must not create a Kubernetes client")

    monkeypatch.setattr(Config, "get_kube_client", fail_if_called)
    monkeypatch.setattr(host_cli, "PrometheusReadClient", FakeClient)
    monkeypatch.setattr(host_cli, "analyze_hosts", fake_analyze_hosts)
    monkeypatch.setattr(host_cli, "print_host_recommendation_table", lambda _batch: print("KRR_TABLE"))

    result = runner.invoke(app, ["host", "recommend", "--prometheus-url", "http://metrics.example"])

    assert result.exit_code == 0, result.stdout + result.stderr
    assert "KRR_TABLE" in result.stdout
    assert called["max_targets"] == 64
    assert called["match_labels"] == {}


def test_all_host_json_formatter_emits_the_batch_contract(monkeypatch):
    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

    batch = HostRecommendationBatch(
        inventory_series_count=1,
        result_count=1,
        results=[HostRecommendationResult(host="worker-a", status="ok")],
    )

    monkeypatch.setattr(host_cli, "PrometheusReadClient", FakeClient)
    monkeypatch.setattr(host_cli, "analyze_hosts", lambda **_kwargs: batch)

    result = runner.invoke(
        app,
        ["host", "recommend", "--prometheus-url", "http://metrics.example", "--formatter", "json"],
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    assert '"schema_version": "1.1"' in result.stdout
    assert '"inventory_series_count": 1' in result.stdout
    assert '"host": "worker-a"' in result.stdout


def test_host_analyze_help_describes_focused_use_cases_and_registers_shared_options(monkeypatch):
    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("host mode must not create a Kubernetes client")

    monkeypatch.setattr(Config, "get_kube_client", fail_if_called)
    result = runner.invoke(app, ["host", "analyze", "--help"], terminal_width=200)

    assert result.exit_code == 0
    analyze_command = get_command(app).commands["host"].commands["analyze"]
    assert set(analyze_command.commands) == {"cpu-scheduling", "memory-pressure", "all"}
    assert "focused" in analyze_command.help

    cpu_command = analyze_command.commands["cpu-scheduling"]
    memory_command = analyze_command.commands["memory-pressure"]
    all_command = analyze_command.commands["all"]
    assert "Use when" in cpu_command.help and "runnable-task delay" in cpu_command.help
    assert "Use when" in memory_command.help and "memory stalls" in memory_command.help
    assert "more data" in all_command.help

    for command in (cpu_command, memory_command, all_command):
        registered_options = {option for param in command.params for option in param.opts}
        host_option = next(param for param in command.params if "--host" in param.opts)
        assert not host_option.required
        assert "--prometheus-url" in registered_options
        assert "--rate-window-seconds" in registered_options
        assert "--minimum-coverage" in registered_options
        assert "--max-response-bytes" in registered_options
        assert "--formatter" in registered_options
        assert "--max-targets" in registered_options


def test_host_analyze_emits_versioned_json_without_kubernetes(monkeypatch):
    class FakeReport:
        def json(self, **_kwargs):
            return (
                '{"schema_version":"1.1","resource_domain":"linux_host",'
                '"analysis_type":"system_performance","analysis_scenario":"cpu_scheduling_delay"}'
            )

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("host mode must not create a Kubernetes client")

    called = {}

    def fake_analyze_host_performance(**kwargs):
        called.update(kwargs)
        return FakeReport()

    monkeypatch.setattr(Config, "get_kube_client", fail_if_called)
    monkeypatch.setattr(host_cli, "PrometheusReadClient", FakeClient)
    monkeypatch.setattr(host_cli, "analyze_host_performance", fake_analyze_host_performance)

    result = runner.invoke(
        app,
        [
            "host",
            "analyze",
            "cpu-scheduling",
            "--prometheus-url",
            "http://metrics.example",
            "--host",
            "worker-a",
            "--window-days",
            "2",
            "--minimum-coverage",
            "0.9",
            "--formatter",
            "json",
        ],
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    assert '"schema_version":"1.1"' in result.stdout
    assert '"analysis_type":"system_performance"' in result.stdout
    assert '"analysis_scenario":"cpu_scheduling_delay"' in result.stdout
    assert called["host"] == "worker-a"
    assert called["minimum_coverage"] == 0.9
    assert called["analysis_scenario"] == "cpu_scheduling_delay"


def _sample_performance_report():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=300)
    return HostPerformanceReport(
        identity=HostIdentity(name="worker-a", kind="hostname", source_label="nodename"),
        window_start=start,
        window_end=end,
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=2,
        minimum_coverage=1.0,
        cpu_context=ResourceAssessment(
            resource="cpu",
            status="observation_only",
            capacity_unit="logical_cores",
            observation_unit="busy_core_equivalents",
            percentile=95,
        ),
        memory_context=ResourceAssessment(
            resource="memory",
            status="observation_only",
            capacity_unit="bytes",
            observation_unit="nonavailable_bytes",
            percentile=95,
        ),
        signals={},
        scenarios=[],
    )


def test_host_analyze_without_host_defaults_to_table_and_uses_target_cap(monkeypatch):
    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

    batch = HostPerformanceBatch(
        inventory_series_count=1,
        result_count=1,
        window_start=datetime(2026, 1, 1, tzinfo=timezone.utc),
        window_end=datetime(2026, 1, 2, tzinfo=timezone.utc),
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=100,
        minimum_coverage=0.8,
        results=[
            HostPerformanceResult(
                host="worker-a",
                status="ok",
                report=_sample_performance_report(),
            )
        ],
    )
    called = {}

    def fake_analyze_hosts_performance(**kwargs):
        called.update(kwargs)
        return batch

    monkeypatch.setattr(host_cli, "PrometheusReadClient", FakeClient)
    monkeypatch.setattr(host_cli, "analyze_hosts_performance", fake_analyze_hosts_performance)
    monkeypatch.setattr(host_cli, "print_host_performance_table", lambda _batch: print("PERFORMANCE_TABLE"))

    result = runner.invoke(
        app,
        ["host", "analyze", "cpu-scheduling", "--prometheus-url", "http://metrics.example"],
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    assert "PERFORMANCE_TABLE" in result.stdout
    assert called["max_targets"] == 64
    assert called["match_labels"] == {}
    assert called["analysis_scenario"] == "cpu_scheduling_delay"


def test_host_analyze_single_host_defaults_to_readable_table(monkeypatch):
    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

    captured = {}
    monkeypatch.setattr(host_cli, "PrometheusReadClient", FakeClient)
    monkeypatch.setattr(host_cli, "analyze_host_performance", lambda **_kwargs: _sample_performance_report())
    monkeypatch.setattr(host_cli, "print_host_performance_table", lambda batch: captured.update(batch=batch))

    result = runner.invoke(
        app,
        [
            "host",
            "analyze",
            "memory-pressure",
            "--prometheus-url",
            "http://metrics.example",
            "--host",
            "worker-a",
        ],
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    assert captured["batch"].result_count == 1
    assert captured["batch"].results[0].host == "worker-a"
    assert captured["batch"].analysis_scenario == "memory_pressure_reclaim"
    assert result.stdout == ""


def test_host_analyze_all_host_json_uses_batch_contract(monkeypatch):
    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            pass

    batch = HostPerformanceBatch(
        inventory_series_count=1,
        result_count=1,
        window_start=datetime(2026, 1, 1, tzinfo=timezone.utc),
        window_end=datetime(2026, 1, 2, tzinfo=timezone.utc),
        step_seconds=300,
        rate_window_seconds=300,
        percentile=95,
        minimum_samples=100,
        minimum_coverage=0.8,
        results=[
            HostPerformanceResult(
                host="worker-a",
                status="ok",
                report=_sample_performance_report(),
            )
        ],
    )
    monkeypatch.setattr(host_cli, "PrometheusReadClient", FakeClient)
    monkeypatch.setattr(host_cli, "analyze_hosts_performance", lambda **_kwargs: batch)

    result = runner.invoke(
        app,
        [
            "host",
            "analyze",
            "all",
            "--prometheus-url",
            "http://metrics.example",
            "--formatter",
            "json",
        ],
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    assert '"schema_version": "1.1"' in result.stdout
    assert '"analysis_type": "system_performance"' in result.stdout
    assert '"analysis_scenario": "all"' in result.stdout
    assert '"inventory_series_count": 1' in result.stdout
