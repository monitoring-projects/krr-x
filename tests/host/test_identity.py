import pytest

from robusta_krr.host.identity import HostIdentityError, parse_instance, resolve_host_identity


def test_hostname_wins_over_ip_instance_and_raw_labels_are_preserved():
    labels = {
        "instance": "192.0.2.10:9100",
        "node": "Worker-A",
        "nodename": "worker-a.",
        "job": "node-exporter",
    }

    identity = resolve_host_identity(labels)

    assert identity.name == "worker-a"
    assert identity.kind == "hostname"
    assert identity.source_label == "node"
    assert identity.aliases == ["192.0.2.10"]
    assert identity.raw_labels == labels


def test_instance_hostname_is_used_when_no_hostname_label_exists():
    identity = resolve_host_identity({"instance": "worker-a.example:9100"})

    assert identity.name == "worker-a.example"
    assert identity.kind == "hostname"
    assert identity.source_label == "instance"


def test_ip_is_used_only_when_no_hostname_is_available():
    identity = resolve_host_identity({"instance": "192.0.2.20:9100"})

    assert identity.name == "192.0.2.20"
    assert identity.kind == "ip"


@pytest.mark.parametrize(
    "value,expected_name,expected_ip",
    [
        ("worker-a (192.0.2.30)", "worker-a", "192.0.2.30"),
        ("[2001:db8::30] (worker-a.example)", "worker-a.example", "2001:db8::30"),
    ],
)
def test_combined_hostname_and_ip_prefers_hostname_and_keeps_alias(value, expected_name, expected_ip):
    identity = resolve_host_identity({"node": value})

    assert identity.name == expected_name
    assert identity.kind == "hostname"
    assert identity.aliases == [expected_ip]
    assert identity.raw_labels == {"node": value}


@pytest.mark.parametrize(
    "instance,expected",
    [
        ("[2001:db8::10]:9100", "2001:db8::10"),
        ("2001:db8::10", "2001:db8::10"),
    ],
)
def test_ipv6_identity(instance, expected):
    parsed = parse_instance(instance)
    identity = resolve_host_identity({"instance": instance})

    assert parsed.value == expected
    assert parsed.kind == "ip"
    assert identity.name == expected
    assert identity.kind == "ip"


def test_conflicting_hostname_labels_are_rejected():
    with pytest.raises(HostIdentityError) as error:
        resolve_host_identity({"node": "worker-a", "nodename": "worker-b", "instance": "192.0.2.10:9100"})

    assert error.value.status == "identity_conflict"


def test_multiple_ip_fallbacks_are_rejected_as_ambiguous():
    with pytest.raises(HostIdentityError, match="conflicting IP labels"):
        resolve_host_identity({"node": "192.0.2.10", "instance": "192.0.2.11:9100"})


def test_missing_identity_is_explicit():
    with pytest.raises(HostIdentityError) as error:
        resolve_host_identity({"job": "node-exporter"})

    assert error.value.status == "identity_missing"
