from __future__ import annotations

import pytest

from privacyfox.core.firewall import (
    host_guard_ruleset,
    namespace_ruleset,
    nat_ruleset,
    panic_ruleset,
    validate_interface_name,
)
from privacyfox.errors import FirewallError
from privacyfox.models import NetworkLayout


@pytest.fixture
def layout() -> NetworkLayout:
    return NetworkLayout.for_session("0123abcd", "wlan0")


def test_namespace_ruleset_is_default_drop(layout: NetworkLayout) -> None:
    rules = namespace_ruleset(layout, ["203.0.113.10"], [443])
    assert "policy drop" in rules
    assert "table inet pf" in rules
    assert "elements = { 203.0.113.10 }" in rules
    assert "elements = { 443 }" in rules
    assert "tcp dport @allowed_ports accept" in rules
    assert "udp dport @allowed_ports accept" in rules
    assert "tcp dport 53 drop" in rules
    assert "udp dport 53 drop" in rules
    assert "meta nfproto ipv6 drop" in rules


def test_namespace_ruleset_sorts_and_deduplicates(layout: NetworkLayout) -> None:
    rules = namespace_ruleset(
        layout,
        ["203.0.113.20", "203.0.113.10", "203.0.113.10"],
        [8443, 443, 443],
    )
    assert "elements = { 203.0.113.10, 203.0.113.20 }" in rules
    assert "elements = { 443, 8443 }" in rules


def test_namespace_ruleset_rejects_ipv6(layout: NetworkLayout) -> None:
    with pytest.raises(FirewallError, match="IPv6"):
        namespace_ruleset(layout, ["2001:db8::1"])


def test_namespace_ruleset_rejects_bad_port(layout: NetworkLayout) -> None:
    with pytest.raises(FirewallError, match="port"):
        namespace_ruleset(layout, ["203.0.113.10"], [70000])


def test_blocked_port_is_never_allowed(layout: NetworkLayout) -> None:
    rules = namespace_ruleset(layout, ["203.0.113.10"], [53, 443])
    assert "elements = { 443 }" in rules
    assert "tcp dport @allowed_ports accept" in rules

    with pytest.raises(FirewallError, match="blocked ports"):
        namespace_ruleset(layout, ["203.0.113.10"], [53])


def test_icmp_uses_explicit_protocol_match(layout: NetworkLayout) -> None:
    rules = namespace_ruleset(layout, ["203.0.113.10"], [443])
    assert "ip daddr @allowed_v4 meta l4proto icmp accept" in rules
    assert "ip daddr @allowed_v4 icmp accept" not in rules


def test_host_guard_does_not_change_global_forward_policy(layout: NetworkLayout) -> None:
    rules = host_guard_ruleset(layout, ["203.0.113.10"], [443])
    assert "chain forward" in rules
    assert "policy accept" in rules
    assert 'iifname "pfh-0123abcd" oifname "wlan0"' in rules
    assert 'iifname "pfh-0123abcd" drop' in rules
    assert "ip daddr @allowed_v4 tcp dport @allowed_ports accept" in rules
    assert "table inet pf_guard" in rules


def test_nat_only_translates_namespace_address(layout: NetworkLayout) -> None:
    rules = nat_ruleset(layout)
    assert "table ip pf_nat" in rules
    assert "ip saddr 10.213.0.2 masquerade" in rules
    assert 'oifname "wlan0"' in rules


def test_panic_has_higher_priority(layout: NetworkLayout) -> None:
    rules = panic_ruleset(layout)
    assert "priority -200" in rules
    assert 'iifname "pfh-0123abcd" drop' in rules
    assert 'oifname "pfh-0123abcd" drop' in rules


def test_interface_name_validation() -> None:
    assert validate_interface_name("wlan0") == "wlan0"
    with pytest.raises(FirewallError):
        validate_interface_name("bad name")
    with pytest.raises(FirewallError):
        validate_interface_name("a" * 16)
    with pytest.raises(FirewallError):
        validate_interface_name('wlan0"\nflush ruleset')


def test_empty_allowlist_renders_no_elements(layout: NetworkLayout) -> None:
    rules = namespace_ruleset(layout, [])
    assert "elements = {  }" not in rules
    assert "policy drop" in rules
