from __future__ import annotations

from pathlib import Path

import pytest

from privacyfox.core.dns import (
    build_hosts,
    build_resolv_conf,
    parse_hosts,
    write_dns_files,
)
from privacyfox.errors import DnsError


def test_build_hosts_pins_names() -> None:
    text = build_hosts({"proxy.example.invalid": "203.0.113.10"})
    parsed = parse_hosts(text)
    assert parsed["proxy.example.invalid"] == "203.0.113.10"
    assert parsed["localhost"] == "127.0.0.1"


def test_build_hosts_is_sorted() -> None:
    text = build_hosts(
        {
            "z.example.invalid": "203.0.113.30",
            "a.example.invalid": "203.0.113.10",
        }
    )
    lines = [line for line in text.splitlines() if "example.invalid" in line]
    assert lines[0].endswith("a.example.invalid")
    assert lines[1].endswith("z.example.invalid")


def test_build_hosts_rejects_ipv6() -> None:
    with pytest.raises(DnsError, match="IPv6"):
        build_hosts({"proxy.example.invalid": "2001:db8::1"})


def test_build_hosts_rejects_bad_hostname() -> None:
    with pytest.raises(DnsError, match="hostname"):
        build_hosts({"not a host": "203.0.113.10"})


def test_resolv_conf_has_no_nameserver() -> None:
    text = build_resolv_conf()
    assert "nameserver" not in text
    assert "DNS is intentionally unavailable" in text


def test_write_dns_files(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    resolv = tmp_path / "resolv.conf"
    write_dns_files(hosts, resolv, {"proxy.example.invalid": "203.0.113.10"})
    assert "203.0.113.10 proxy.example.invalid" in hosts.read_text()
    assert "nameserver" not in resolv.read_text()
