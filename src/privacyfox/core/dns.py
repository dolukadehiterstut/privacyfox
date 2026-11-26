"""Pinned name resolution for the sandbox.

The namespace has no DNS at all.  Before the sandbox is locked down, the
host resolves every hostname the extension needs and writes the answers to a
private ``hosts`` file.  That file is bind-mounted over ``/etc/hosts`` inside
the browser's mount namespace, and ``/etc/resolv.conf`` is replaced with a
comment-only file.

This has two useful properties:

* a DNS query can never reveal the sites the user visits;
* if the VPN extension fails to start, the browser cannot resolve anything
  that is not pinned, so it fails closed instead of falling back to the
  host resolver.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from pathlib import Path

from privacyfox.errors import DnsError
from privacyfox.util import is_valid_hostname

_HEADER = """\
# privacyFox: pinned hosts for this session.
# This file is generated on tmpfs and removed when the session ends.
127.0.0.1 localhost
::1 localhost ip6-localhost ip6-loopback
"""

_RESOLV = """\
# privacyFox: DNS is intentionally unavailable inside the sandbox.
# All required names are pinned in /etc/hosts; everything else fails closed.
"""


def _validate(mapping: Mapping[str, str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for host, address in mapping.items():
        if not is_valid_hostname(host):
            raise DnsError(f"invalid hostname in pinned hosts map: {host!r}")
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError as exc:
            raise DnsError(f"invalid address for {host!r}: {address!r}") from exc
        if parsed.version != 4:
            raise DnsError(f"IPv6 is disabled; refusing {address!r} for {host!r}")
        result[host] = str(parsed)
    return result


def build_hosts(mapping: Mapping[str, str]) -> str:
    """Render a hosts file with one line per pinned name."""

    pinned = _validate(mapping)
    lines = [_HEADER]
    for host in sorted(pinned):
        lines.append(f"{pinned[host]} {host}\n")
    return "".join(lines)


def build_resolv_conf() -> str:
    return _RESOLV


def write_dns_files(
    hosts_path: Path,
    resolv_path: Path,
    mapping: Mapping[str, str],
) -> None:
    """Write both files with restrictive permissions.

    They live on the private tmpfs, so ``0644`` is fine, but the directory is
    mode ``0700`` and owned by the unprivileged user.
    """

    hosts_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        hosts_path.write_text(build_hosts(mapping), encoding="utf-8")
        resolv_path.write_text(build_resolv_conf(), encoding="utf-8")
        os.chmod(hosts_path, 0o644)
        os.chmod(resolv_path, 0o644)
    except OSError as exc:
        raise DnsError(f"cannot write pinned DNS files: {exc}") from exc


def parse_hosts(text: str) -> dict[str, str]:
    """Parse the simple subset used by tests and diagnostics."""

    result: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        address, *names = parts
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue
        if parsed.version != 4:
            continue
        for name in names:
            result[name] = str(parsed)
    return result
