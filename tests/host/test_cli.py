from unittest.mock import Mock

from click.testing import Result
from typer.main import get_command
from typer.testing import CliRunner

from robusta_krr.core.models.config import Config
from robusta_krr.host import cli as host_cli
from robusta_krr.host.models import HostRecommendationBatch, HostRecommendationResult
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
