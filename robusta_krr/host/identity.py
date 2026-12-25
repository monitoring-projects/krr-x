import ipaddress
import re
from typing import Dict, NamedTuple, Optional, Union

from .models import HostIdentity

HOSTNAME_LABELS = ("node", "nodename", "hostname")


class HostIdentityError(ValueError):
    def __init__(self, message: str, status: str = "identity_conflict") -> None:
        super().__init__(message)
        self.status = status


class ParsedAddress(NamedTuple):
    value: str
    kind: str
    ip_alias: Optional[str] = None


def _normalise_hostname(value: str) -> str:
    hostname = value.strip().rstrip(".").lower()
    if (
        not hostname
        or any(char.isspace() for char in hostname)
        or any(char in hostname for char in "/()[],")
        or ":" in hostname
    ):
        raise ValueError("invalid hostname")
    return hostname


def _parse_combined_identity(value: str) -> Optional[ParsedAddress]:
    match = re.fullmatch(r"(?P<left>[^\s(),/]+)\s*\((?P<right>[^()]+)\)(?::[0-9]+)?", value)
    if not match:
        return None

    left, right = match.group("left"), match.group("right").strip()
    left_ip = right_ip = None
    try:
        left_ip = ipaddress.ip_address(left.strip("[]"))
    except ValueError:
        pass
    try:
        right_ip = ipaddress.ip_address(right.strip("[]"))
    except ValueError:
        pass

    if bool(left_ip) == bool(right_ip):
        raise ValueError("combined identity must contain one hostname and one IP address")
    hostname = _normalise_hostname(right if left_ip is not None else left)
    address = left_ip if left_ip is not None else right_ip
    if address is None:
        raise ValueError("combined identity must contain one hostname and one IP address")
    return ParsedAddress(hostname, "hostname", address.compressed.lower())


def parse_instance(value: str) -> ParsedAddress:
    """Parse a hostname or IP from an instance-like value, including an optional port."""
    raw = value.strip()
    if not raw:
        raise ValueError("empty instance value")

    combined = _parse_combined_identity(raw)
    if combined is not None:
        return combined

    if raw.startswith("["):
        closing = raw.find("]")
        if closing < 0:
            raise ValueError("unterminated bracketed IP address")
        host = raw[1:closing]
        suffix = raw[closing + 1 :]
        if suffix and (not suffix.startswith(":") or not suffix[1:].isdigit()):
            raise ValueError("invalid port suffix")
        bracket_address = ipaddress.ip_address(host)
        if bracket_address.version != 6:
            raise ValueError("brackets are only supported for IPv6 addresses")
        return ParsedAddress(bracket_address.compressed.lower(), "ip")

    address: Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        address = None

    if address is not None:
        return ParsedAddress(address.compressed.lower(), "ip")

    if raw.count(":") == 1:
        host, _, port = raw.rpartition(":")
        if port.isdigit():
            raw = host
    elif raw.count(":") > 1:
        raise ValueError("IPv6 instances with a port must use brackets")

    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return ParsedAddress(_normalise_hostname(raw), "hostname")

    return ParsedAddress(address.compressed.lower(), "ip")


def resolve_host_identity(labels: Dict[str, str]) -> HostIdentity:
    """Prefer a reported hostname; retain IP aliases and reject conflicting names."""
    hostname_candidates: Dict[str, str] = {}
    ip_candidates: Dict[str, str] = {}

    def add_candidate(parsed: ParsedAddress, label: str) -> None:
        candidates = hostname_candidates if parsed.kind == "hostname" else ip_candidates
        candidates.setdefault(parsed.value, label)
        if parsed.ip_alias:
            ip_candidates.setdefault(parsed.ip_alias, label)

    for label in HOSTNAME_LABELS:
        value = labels.get(label, "").strip()
        if not value:
            continue
        try:
            parsed = parse_instance(value)
        except ValueError as error:
            raise HostIdentityError("invalid identity value in label {!r}".format(label)) from error
        add_candidate(parsed, label)

    instance = labels.get("instance", "").strip()
    parsed_instance: Optional[ParsedAddress] = None
    if instance:
        try:
            parsed_instance = parse_instance(instance)
        except ValueError as error:
            raise HostIdentityError("invalid Prometheus instance label") from error
        add_candidate(parsed_instance, "instance")

    if len(hostname_candidates) > 1:
        names = ", ".join(sorted(hostname_candidates))
        raise HostIdentityError("conflicting hostname labels identify multiple hosts: {}".format(names))

    if hostname_candidates:
        name, source_label = next(iter(hostname_candidates.items()))
        if parsed_instance is not None and parsed_instance.kind == "hostname" and parsed_instance.value != name:
            raise HostIdentityError("hostname labels conflict with the hostname in instance")
        aliases = sorted(ip_candidates)
        return HostIdentity(
            name=name,
            kind="hostname",
            source_label=source_label,
            aliases=aliases,
            raw_labels=dict(labels),
        )

    if len(ip_candidates) > 1:
        addresses = ", ".join(sorted(ip_candidates))
        raise HostIdentityError("conflicting IP labels identify multiple hosts: {}".format(addresses))
    if ip_candidates:
        name, source_label = next(iter(ip_candidates.items()))
        return HostIdentity(name=name, kind="ip", source_label=source_label, raw_labels=dict(labels))

    raise HostIdentityError(
        "no hostname or IP identity found in node, nodename, hostname, or instance", "identity_missing"
    )
