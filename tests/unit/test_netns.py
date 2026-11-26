from __future__ import annotations

from pathlib import Path

import pytest

from helpers import FakeRunner, fail, ok
from privacyfox.core.netns import (
    NetworkManager,
    cleanup_stale,
    detect_uplink,
    list_links,
    list_namespaces,
)
from privacyfox.models import NetworkLayout


@pytest.fixture
def layout() -> NetworkLayout:
    return NetworkLayout.for_session("0123abcd", "wlan0")


def test_list_namespaces_parses_output(fake_runner: FakeRunner) -> None:
    fake_runner.responses[("ip", "netns", "list")] = ok("pf-abc12345 (id: 0)\nother\n")
    assert list_namespaces(fake_runner) == ("pf-abc12345", "other")


def test_list_links_parses_output(fake_runner: FakeRunner) -> None:
    fake_runner.responses[("ip", "-o", "link", "show")] = ok(
        "1: lo: <LOOPBACK,UP> mtu 65536\n"
        "2: pfh-abc: <BROADCAST> mtu 1500\n"
        "3: pfv-abc@pfh-abc: <BROADCAST> mtu 1500\n"
    )
    assert list_links(fake_runner) == ("lo", "pfh-abc", "pfv-abc")


def test_detect_uplink_uses_route_get(fake_runner: FakeRunner) -> None:
    fake_runner.responses[("ip", "-4", "route", "get", "1.1.1.1")] = ok(
        "1.1.1.1 via 192.168.1.1 dev wlan0 src 192.168.1.20 uid 1000\n"
    )
    assert detect_uplink(fake_runner) == "wlan0"


def test_detect_uplink_falls_back_to_default_route(fake_runner: FakeRunner) -> None:
    fake_runner.responses[("ip", "-4", "route", "get", "1.1.1.1")] = fail("unreachable")
    fake_runner.responses[("ip", "-4", "route", "show", "default")] = ok(
        "default via 10.0.0.1 dev eth0 proto dhcp\n"
    )
    assert detect_uplink(fake_runner) == "eth0"


def test_detect_uplink_rejects_loopback(fake_runner: FakeRunner) -> None:
    fake_runner.responses[("ip", "-4", "route", "get", "1.1.1.1")] = ok(
        "1.1.1.1 dev lo src 127.0.0.1\n"
    )
    fake_runner.responses[("ip", "-4", "route", "show", "default")] = ok("")
    with pytest.raises(Exception, match="uplink"):
        detect_uplink(fake_runner)


def test_create_builds_namespace_and_veth(
    fake_runner: FakeRunner, layout: NetworkLayout
) -> None:
    manager = NetworkManager(fake_runner, layout)
    manager.create()
    commands = fake_runner.commands
    assert ("ip", "netns", "add", "pf-0123abcd") in commands
    assert (
        "ip",
        "link",
        "add",
        "pfh-0123abcd",
        "type",
        "veth",
        "peer",
        "name",
        "pfv-0123abcd",
    ) in commands
    assert ("ip", "link", "set", "pfv-0123abcd", "netns", "pf-0123abcd") in commands
    assert ("ip", "addr", "add", "10.213.0.1/30", "dev", "pfh-0123abcd") in commands
    assert (
        "ip",
        "-n",
        "pf-0123abcd",
        "route",
        "add",
        "default",
        "via",
        "10.213.0.1",
        "dev",
        "pfv-0123abcd",
    ) in commands
    assert any("disable_ipv6=1" in " ".join(command) for command in commands)


def test_install_firewall_order_and_rulesets(
    fake_runner: FakeRunner, layout: NetworkLayout, tmp_path: Path
) -> None:
    ip_forward = tmp_path / "ip_forward"
    ip_forward.write_text("0\n")
    state = tmp_path / "ip_forward.previous"
    manager = NetworkManager(
        fake_runner, layout, ip_forward_path=ip_forward, state_file=state
    )
    manager.install_firewall(["203.0.113.10"], [443])

    rulesets = fake_runner.rulesets()
    assert any("table inet pf" in rules for rules in rulesets)
    assert any("table inet pf_guard" in rules for rules in rulesets)
    assert any("table ip pf_nat" in rules for rules in rulesets)
    assert state.read_text().strip() == "0"

    ns_index = next(
        index
        for index, command in enumerate(fake_runner.commands)
        if command[:5] == ("ip", "netns", "exec", "pf-0123abcd", "nft")
    )
    guard_index = next(
        index
        for index, command in enumerate(fake_runner.commands)
        if command == ("nft", "-f", "-")
    )
    assert ns_index < guard_index


def test_teardown_removes_everything(
    fake_runner: FakeRunner, layout: NetworkLayout, tmp_path: Path
) -> None:
    ip_forward = tmp_path / "ip_forward"
    ip_forward.write_text("0\n")
    state = tmp_path / "ip_forward.previous"
    fake_runner.responses[("ip", "netns", "list")] = ok("pf-0123abcd\n")
    fake_runner.responses[("ip", "-o", "link", "show")] = ok(
        "2: pfh-0123abcd: <BROADCAST> mtu 1500\n"
        "3: pfv-0123abcd@pfh-0123abcd: <BROADCAST> mtu 1500\n"
    )
    manager = NetworkManager(
        fake_runner, layout, ip_forward_path=ip_forward, state_file=state
    )
    manager._previous_forward = "0"
    manager.teardown()

    assert ("nft", "delete", "table", "inet", "pf_guard") in fake_runner.commands
    assert ("nft", "delete", "table", "ip", "pf_nat") in fake_runner.commands
    assert ("nft", "delete", "table", "inet", "pf_panic") in fake_runner.commands
    assert ("ip", "link", "delete", "pfh-0123abcd") in fake_runner.commands
    assert ("ip", "netns", "delete", "pf-0123abcd") in fake_runner.commands
    assert not state.exists()


def test_cleanup_stale_only_touches_prefixed_resources(fake_runner: FakeRunner) -> None:
    fake_runner.responses[("ip", "netns", "list")] = ok("pf-deadbeef\notherns\n")
    fake_runner.responses[("ip", "-o", "link", "show")] = ok(
        "1: lo: <LOOPBACK>\n"
        "2: pfh-deadbeef: <BROADCAST>\n"
        "3: pfv-deadbeef@pfh-deadbeef: <BROADCAST>\n"
        "4: eth0: <BROADCAST>\n"
    )
    notes = cleanup_stale(fake_runner)
    assert any("pf-deadbeef" in note for note in notes)
    assert ("ip", "netns", "delete", "pf-deadbeef") in fake_runner.commands
    assert ("ip", "netns", "delete", "otherns") not in fake_runner.commands
    assert ("ip", "link", "delete", "eth0") not in fake_runner.commands
    assert ("ip", "link", "delete", "pfh-deadbeef") in fake_runner.commands
    assert ("ip", "link", "delete", "pfv-deadbeef") in fake_runner.commands


def test_delete_table_treats_missing_as_success(
    fake_runner: FakeRunner, layout: NetworkLayout
) -> None:
    fake_runner.responses[("nft", "delete", "table", "inet", "pf_guard")] = fail(
        "Error: No such file or directory"
    )
    manager = NetworkManager(fake_runner, layout)
    assert manager._delete_table("inet", "pf_guard") is True


def test_enable_and_restore_ip_forward(
    fake_runner: FakeRunner, layout: NetworkLayout, tmp_path: Path
) -> None:
    ip_forward = tmp_path / "ip_forward"
    ip_forward.write_text("0\n")
    state = tmp_path / "ip_forward.previous"
    manager = NetworkManager(
        fake_runner, layout, ip_forward_path=ip_forward, state_file=state
    )
    manager.enable_ip_forward()
    assert state.read_text().strip() == "0"
    assert ("sysctl", "-q", "-w", "net.ipv4.ip_forward=1") in fake_runner.commands
    manager.restore_ip_forward()
    assert ("sysctl", "-q", "-w", "net.ipv4.ip_forward=0") in fake_runner.commands
    assert not state.exists()
