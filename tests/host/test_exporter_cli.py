from typer.main import get_command

from robusta_krr.main import app


def test_pcp_commands_are_registered_with_purpose_and_target_port():
    host = get_command(app).commands["host"]
    pcp = host.commands["pcp"]
    io_pressure = pcp.commands["io-pressure"]

    assert set(pcp.commands) == {"status", "io-pressure"}
    assert "host-wide I/O PSI" in pcp.help
    assert "not device-level attribution" in io_pressure.help
    assert any("--target-port" in parameter.opts for parameter in io_pressure.params)
    assert all(
        not any(option.startswith("--namespace") for option in parameter.opts)
        for command in pcp.commands.values()
        for parameter in command.params
    )


def test_ebpf_commands_are_registered_with_exporter_requirements_and_boundaries():
    host = get_command(app).commands["host"]
    ebpf = host.commands["ebpf"]

    assert set(ebpf.commands) == {
        "status",
        "block-io-latency",
        "reclaim-latency",
        "cephfs-latency",
        "tcp-listener-pressure",
        "llc-trend",
    }
    block = ebpf.commands["block-io-latency"]
    trend = ebpf.commands["llc-trend"]
    assert "not application I/O latency" in block.help
    assert any("--namespace" in parameter.opts for parameter in block.params)
    assert any("--target-port" in parameter.opts for parameter in block.params)
    assert "same event" in trend.help
    assert any("--baseline-start" in parameter.opts for parameter in trend.params)
    assert all(
        any("--namespace" in parameter.opts for parameter in command.params) for command in ebpf.commands.values()
    )
