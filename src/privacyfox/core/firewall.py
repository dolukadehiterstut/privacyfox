"""Pure nftables rule generation.

This module deliberately contains no I/O.  Every function returns a complete
ruleset as text, which makes the security-critical part of privacyFox easy to
review and trivial to unit test.

Three tables are involved:

``pf`` (inside the namespace)
    Default-drop for input, forward and output.  Loopback and established
    traffic are allowed; DNS is blocked outright; everything else must be
    addressed to a pinned proxy endpoint.

``pf_guard`` (host)
    An additional filter table that only touches the veth pair.  The host
    forward chain keeps its ``accept`` policy so Docker, libvirt and other
    forwarding setups are not disturbed.  Traffic entering from the veth is
    accepted only when it is addressed to a pinned endpoint and leaves
    through the detected uplink; everything else from the veth is dropped.

``pf_nat`` (host)
    A single masquerade rule for the namespace address.

``pf_panic`` (host)
    A higher-priority table used to fail closed immediately.  It is installed
    before the normal guard is removed, so there is no window in which
    traffic can escape.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence

from privacyfox.constants import (
    BLOCKED_PORTS,
    DEFAULT_PROXY_PORTS,
    FILTER_PRIORITY,
    HOST_GUARD_TABLE,
    HOST_NAT_TABLE,
    HOST_PANIC_TABLE,
    NS_TABLE,
    SRCNAT_PRIORITY,
)
from privacyfox.errors import FirewallError
from privacyfox.models import NetworkLayout

_IFNAME_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}$")


def _quote(value: str) -> str:
    if '"' in value or "\n" in value or "\r" in value:
        raise FirewallError(f"unsafe nftables string: {value!r}")
    return f'"{value}"'


def validate_interface_name(name: str) -> str:
    if not _IFNAME_RE.match(name):
        raise FirewallError(f"invalid interface name: {name!r}")
    return name


def _sorted_ips(ips: Iterable[str]) -> tuple[str, ...]:
    unique: dict[str, None] = {}
    for raw in ips:
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise FirewallError(f"invalid allow-list address {raw!r}") from exc
        if address.version != 4:
            raise FirewallError(f"IPv6 is disabled; refusing {raw!r}")
        unique.setdefault(str(address), None)
    return tuple(sorted(unique, key=ipaddress.ip_address))


def _elements(ips: Sequence[str], indent: str = "        ") -> str:
    if not ips:
        return ""
    joined = ", ".join(ips)
    return f"{indent}elements = {{ {joined} }}\n"


def _sorted_ports(ports: Iterable[int] | None) -> tuple[int, ...]:
    values = tuple(DEFAULT_PROXY_PORTS if ports is None else ports)
    if not values:
        values = DEFAULT_PROXY_PORTS
    unique: dict[int, None] = {}
    for port in values:
        if isinstance(port, bool) or not isinstance(port, int):
            raise FirewallError(f"invalid port: {port!r}")
        if not 1 <= port <= 65535:
            raise FirewallError(f"port out of range: {port}")
        if port in BLOCKED_PORTS:
            # DNS is never allowed, even if a profile lists it.
            continue
        unique.setdefault(port, None)
    if not unique:
        raise FirewallError("no usable ports remain after removing blocked ports")
    return tuple(sorted(unique))


def _port_elements(ports: Sequence[int], indent: str = "        ") -> str:
    joined = ", ".join(str(port) for port in ports)
    return f"{indent}elements = {{ {joined} }}\n"


def _blocked_port_rules(indent: str = "        ") -> str:
    lines = []
    for port in BLOCKED_PORTS:
        lines.append(f"{indent}tcp dport {port} drop")
        lines.append(f"{indent}udp dport {port} drop")
    return "\n".join(lines) + "\n"


def namespace_ruleset(
    layout: NetworkLayout,
    allowed_ips: Iterable[str],
    ports: Iterable[int] | None = None,
) -> str:
    """Ruleset installed *inside* the sandbox namespace."""

    ips = _sorted_ips(allowed_ips)
    allowed_ports = _sorted_ports(ports)
    elements = _elements(ips)
    port_elements = _port_elements(allowed_ports)
    gateway = layout.host_ip
    return f"""\
# privacyFox namespace ruleset: default drop, pinned egress only.
table inet {NS_TABLE} {{
    set allowed_v4 {{
        type ipv4_addr
{elements}    }}

    set allowed_ports {{
        type inet_service
{port_elements}    }}

    chain input {{
        type filter hook input priority {FILTER_PRIORITY}; policy drop;
        iifname "lo" accept
        ct state established,related accept
        icmp type {{ echo-request, echo-reply, destination-unreachable, time-exceeded }} accept
    }}

    chain forward {{
        type filter hook forward priority {FILTER_PRIORITY}; policy drop;
    }}

    chain output {{
        type filter hook output priority {FILTER_PRIORITY}; policy drop;
        meta nfproto ipv6 drop
        oifname "lo" accept
{_blocked_port_rules()}        ct state established,related accept
        ip daddr @allowed_v4 tcp dport @allowed_ports accept
        ip daddr @allowed_v4 udp dport @allowed_ports accept
        ip daddr @allowed_v4 meta l4proto icmp accept
        ip daddr {gateway} icmp type {{ echo-request, echo-reply }} accept
        icmp type {{ destination-unreachable, time-exceeded }} accept
    }}
}}
"""


def host_guard_ruleset(
    layout: NetworkLayout,
    allowed_ips: Iterable[str],
    ports: Iterable[int] | None = None,
) -> str:
    """Host-side guard for the veth pair.

    The chain policy is ``accept`` on purpose.  privacyFox must not break
    unrelated forwarding (containers, virtual machines).  The rules below
    match only the namespace's veth, and the first two rules make sure that
    no packet from the namespace can escape except to a pinned address via
    the uplink.
    """

    ips = _sorted_ips(allowed_ips)
    allowed_ports = _sorted_ports(ports)
    elements = _elements(ips)
    port_elements = _port_elements(allowed_ports)
    host_veth = validate_interface_name(layout.host_veth)
    uplink = validate_interface_name(layout.uplink)
    ns_ip = layout.namespace_ip
    return f"""\
# privacyFox host guard: only the namespace veth is affected.
table inet {HOST_GUARD_TABLE} {{
    set allowed_v4 {{
        type ipv4_addr
{elements}    }}

    set allowed_ports {{
        type inet_service
{port_elements}    }}

    chain forward {{
        type filter hook forward priority {FILTER_PRIORITY}; policy accept;
        iifname {_quote(host_veth)} oifname {_quote(uplink)} ip saddr {ns_ip} ip daddr @allowed_v4 tcp dport @allowed_ports accept
        iifname {_quote(host_veth)} oifname {_quote(uplink)} ip saddr {ns_ip} ip daddr @allowed_v4 udp dport @allowed_ports accept
        iifname {_quote(host_veth)} oifname {_quote(uplink)} ip saddr {ns_ip} ip daddr @allowed_v4 meta l4proto icmp accept
        iifname {_quote(host_veth)} drop
        oifname {_quote(host_veth)} ct state established,related accept
        oifname {_quote(host_veth)} icmp type {{ destination-unreachable, time-exceeded }} accept
        oifname {_quote(host_veth)} drop
    }}

    chain input {{
        type filter hook input priority {FILTER_PRIORITY}; policy accept;
        iifname {_quote(host_veth)} drop
    }}

    chain output {{
        type filter hook output priority {FILTER_PRIORITY}; policy accept;
        oifname {_quote(host_veth)} ct state established,related accept
        oifname {_quote(host_veth)} icmp type {{ destination-unreachable, time-exceeded }} accept
        oifname {_quote(host_veth)} drop
    }}
}}
"""


def nat_ruleset(layout: NetworkLayout) -> str:
    """Masquerade traffic from the namespace as the host."""

    uplink = validate_interface_name(layout.uplink)
    return f"""\
# privacyFox NAT: only the namespace address is translated.
table ip {HOST_NAT_TABLE} {{
    chain postrouting {{
        type nat hook postrouting priority {SRCNAT_PRIORITY}; policy accept;
        oifname {_quote(uplink)} ip saddr {layout.namespace_ip} masquerade
    }}
}}
"""


def panic_ruleset(layout: NetworkLayout) -> str:
    """A higher-priority drop for the veth, installed before teardown.

    Adding this table first means the normal guard and NAT can be removed
    afterwards without a window in which packets are forwarded.
    """

    host_veth = validate_interface_name(layout.host_veth)
    return f"""\
# privacyFox panic: fail closed before the guard is removed.
table inet {HOST_PANIC_TABLE} {{
    chain forward {{
        type filter hook forward priority -200; policy accept;
        iifname {_quote(host_veth)} drop
        oifname {_quote(host_veth)} drop
    }}

    chain input {{
        type filter hook input priority -200; policy accept;
        iifname {_quote(host_veth)} drop
    }}

    chain output {{
        type filter hook output priority -200; policy accept;
        oifname {_quote(host_veth)} drop
    }}
}}
"""


def delete_table_argv(family: str, name: str) -> tuple[str, ...]:
    return ("nft", "delete", "table", family, name)


def namespace_delete_argv(layout: NetworkLayout) -> tuple[str, ...]:
    return (
        "ip",
        "netns",
        "exec",
        layout.namespace,
        "nft",
        "delete",
        "table",
        "inet",
        NS_TABLE,
    )
