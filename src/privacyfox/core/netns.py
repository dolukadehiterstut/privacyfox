"""Lifecycle of the network namespace, veth pair, NAT and guard tables.

The order of operations is security-relevant:

1. create the namespace and veth pair (no forwarding yet);
2. install the default-drop rules *inside* the namespace;
3. install the host guard that only permits the pinned endpoints;
4. enable IPv4 forwarding;
5. install the masquerade rule.

At no point is there a path from the namespace to the uplink that is not
covered by both the namespace ruleset and the host guard.  Teardown does the
reverse: a high-priority panic table is installed first, then the normal
tables and links are removed.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import re
from collections.abc import Iterable
from pathlib import Path

from privacyfox.constants import (
    DEFAULT_PROXY_PORTS,
    HOST_GUARD_TABLE,
    HOST_NAT_TABLE,
    HOST_PANIC_TABLE,
    HOST_VETH_PREFIX,
    IPV4_FORWARD_SYSCTL,
    IPV6_DISABLE_SYSCTLS,
    NAMESPACE_PREFIX,
    NS_TABLE,
    NS_VETH_PREFIX,
)
from privacyfox.core.command import CommandRunner
from privacyfox.core.firewall import (
    host_guard_ruleset,
    namespace_ruleset,
    nat_ruleset,
    panic_ruleset,
)
from privacyfox.errors import (
    FirewallError,
    NamespaceExistsError,
    NetworkError,
    TeardownError,
)
from privacyfox.models import NetworkLayout

_LOG = logging.getLogger(__name__)

_DEFAULT_TARGET = "1.1.1.1"
_DEV_RE = re.compile(r"\bdev\s+(\S+)")
_LINK_RE = re.compile(r"^\d+:\s+([^:@\s]+)")


def _first_token_lines(output: str) -> list[str]:
    return [line.split()[0] for line in output.splitlines() if line.strip()]


def list_namespaces(runner: CommandRunner) -> tuple[str, ...]:
    result = runner.run(("ip", "netns", "list"), check=False)
    if not result.ok:
        return ()
    return tuple(_first_token_lines(result.stdout))


def list_links(runner: CommandRunner) -> tuple[str, ...]:
    result = runner.run(("ip", "-o", "link", "show"), check=False)
    if not result.ok:
        return ()
    names: list[str] = []
    for line in result.stdout.splitlines():
        match = _LINK_RE.match(line)
        if match:
            names.append(match.group(1))
    return tuple(names)


def detect_uplink(runner: CommandRunner, target: str = _DEFAULT_TARGET) -> str:
    """Return the interface the host would use to reach ``target``.

    ``ip route get`` is preferred because it follows policy routing.  If it
    fails, the first default route is used.  Loopback is never accepted.
    """

    result = runner.run(("ip", "-4", "route", "get", target), check=False)
    if result.ok:
        match = _DEV_RE.search(result.stdout)
        if match and match.group(1) != "lo":
            return match.group(1)

    fallback = runner.run(("ip", "-4", "route", "show", "default"), check=False)
    if fallback.ok:
        for line in fallback.stdout.splitlines():
            match = _DEV_RE.search(line)
            if match and match.group(1) != "lo":
                return match.group(1)
    raise NetworkError(
        "cannot determine the host uplink; connect to a network and try again"
    )


def _nft_apply(
    runner: CommandRunner,
    ruleset: str,
    *,
    namespace: str | None = None,
    check: bool = True,
) -> None:
    argv: tuple[str, ...]
    if namespace is None:
        argv = ("nft", "-f", "-")
    else:
        argv = ("ip", "netns", "exec", namespace, "nft", "-f", "-")
    result = runner.run(argv, check=False, input_text=ruleset)
    if check and not result.ok:
        raise FirewallError(f"nftables rejected the ruleset: {result.stderr.strip()}")


class NetworkManager:
    """Owns one sandbox's network resources."""

    def __init__(
        self,
        runner: CommandRunner,
        layout: NetworkLayout,
        *,
        ip_forward_path: Path = IPV4_FORWARD_SYSCTL,
        state_file: Path | None = None,
    ) -> None:
        self.runner = runner
        self.layout = layout
        self.ip_forward_path = ip_forward_path
        self.state_file = state_file
        self._previous_forward: str | None = None

    # ------------------------------------------------------------------
    # Creation
    # ------------------------------------------------------------------

    def create(self) -> None:
        if self.layout.namespace in list_namespaces(self.runner):
            raise NamespaceExistsError(f"namespace {self.layout.namespace} already exists")
        try:
            self._create_namespace()
            self._configure_links()
            self._disable_ipv6()
        except Exception as exc:
            self._teardown_quietly()
            if isinstance(exc, NetworkError):
                raise
            raise NetworkError(f"failed to create sandbox: {exc}") from exc

    def _create_namespace(self) -> None:
        layout = self.layout
        self.runner.run(("ip", "netns", "add", layout.namespace))
        self.runner.run(
            ("ip", "link", "add", layout.host_veth, "type", "veth", "peer", "name", layout.ns_veth)
        )
        self.runner.run(("ip", "link", "set", layout.ns_veth, "netns", layout.namespace))

    def _configure_links(self) -> None:
        layout = self.layout
        self.runner.run(("ip", "addr", "add", layout.network, "dev", layout.host_veth))
        self.runner.run(("ip", "link", "set", layout.host_veth, "up"))

        self.runner.run(("ip", "-n", layout.namespace, "link", "set", "lo", "up"))
        self.runner.run(
            (
                "ip",
                "-n",
                layout.namespace,
                "addr",
                "add",
                layout.namespace_network,
                "dev",
                layout.ns_veth,
            )
        )
        self.runner.run(
            ("ip", "-n", layout.namespace, "link", "set", layout.ns_veth, "up")
        )
        self.runner.run(
            (
                "ip",
                "-n",
                layout.namespace,
                "route",
                "add",
                "default",
                "via",
                layout.host_ip,
                "dev",
                layout.ns_veth,
            )
        )

    def _disable_ipv6(self) -> None:
        for key in IPV6_DISABLE_SYSCTLS:
            result = self.runner.run(
                (
                    "ip",
                    "netns",
                    "exec",
                    self.layout.namespace,
                    "sysctl",
                    "-q",
                    "-w",
                    f"{key}=1",
                ),
                check=False,
            )
            if not result.ok:
                # Some kernels are built without IPv6 at all.  That is not a
                # failure; the namespace is still fail-closed because the
                # output chain drops IPv6 explicitly.
                _LOG.debug("could not set %s in %s: %s", key, self.layout.namespace, result.stderr)

    # ------------------------------------------------------------------
    # Firewall
    # ------------------------------------------------------------------

    def install_firewall(
        self, allowed_ips: Iterable[str], ports: Iterable[int] | None = None
    ) -> None:
        ips = tuple(allowed_ips)
        _nft_apply(
            self.runner,
            namespace_ruleset(self.layout, ips, ports),
            namespace=self.layout.namespace,
        )
        _nft_apply(self.runner, host_guard_ruleset(self.layout, ips, ports))
        self._install_ufw_compat(ips, ports)
        self.enable_ip_forward()
        _nft_apply(self.runner, nat_ruleset(self.layout))

    def panic(self) -> None:
        """Fail closed immediately, before any normal table is removed."""

        try:
            _nft_apply(self.runner, panic_ruleset(self.layout))
        except FirewallError as exc:
            _LOG.error("panic table could not be installed: %s", exc)
        self._delete_table("ip", HOST_NAT_TABLE)

    # ------------------------------------------------------------------
    # IPv4 forwarding
    # ------------------------------------------------------------------

    def _read_forward(self) -> str:
        try:
            return self.ip_forward_path.read_text(encoding="ascii").strip()
        except OSError:
            return "0"

    def enable_ip_forward(self) -> None:
        if self._previous_forward is None:
            self._previous_forward = self._read_forward()
            if self.state_file is not None:
                try:
                    self.state_file.parent.mkdir(parents=True, exist_ok=True)
                    self.state_file.write_text(self._previous_forward, encoding="ascii")
                except OSError as exc:
                    _LOG.warning("cannot record previous ip_forward value: %s", exc)
        if self._previous_forward == "1":
            return
        result = self.runner.run(
            ("sysctl", "-q", "-w", "net.ipv4.ip_forward=1"), check=False
        )
        if not result.ok:
            # Fall back to a direct write when sysctl is unavailable.
            try:
                self.ip_forward_path.write_text("1\n", encoding="ascii")
            except OSError as exc:
                raise NetworkError(f"cannot enable IPv4 forwarding: {exc}") from exc

    def restore_ip_forward(self) -> None:
        value = self._previous_forward
        if self.state_file is not None and self.state_file.exists():
            with contextlib.suppress(OSError):
                value = self.state_file.read_text(encoding="ascii").strip() or value
        if value is None:
            return
        result = self.runner.run(
            ("sysctl", "-q", "-w", f"net.ipv4.ip_forward={value}"), check=False
        )
        if not result.ok:
            try:
                self.ip_forward_path.write_text(value + "\n", encoding="ascii")
            except OSError as exc:
                _LOG.warning("cannot restore IPv4 forwarding: %s", exc)
        if self.state_file is not None:
            with contextlib.suppress(OSError):
                self.state_file.unlink(missing_ok=True)
        self._previous_forward = None

    # ------------------------------------------------------------------
    # Teardown
    # ------------------------------------------------------------------

    def teardown(self) -> None:
        errors: list[str] = []
        self.panic()
        errors.extend(self._teardown_steps())
        try:
            self.restore_ip_forward()
        except Exception as exc:  # pragma: no cover - defensive
            errors.append(f"restore ip_forward: {exc}")
        if errors:
            raise TeardownError("; ".join(errors))

    def _teardown_quietly(self) -> None:
        try:
            self.teardown()
        except Exception as exc:  # pragma: no cover - best effort
            _LOG.debug("teardown after failure reported: %s", exc)

    def _teardown_steps(self) -> list[str]:
        errors: list[str] = []
        layout = self.layout
        namespaces = list_namespaces(self.runner)
        if layout.namespace in namespaces:
            result = self.runner.run(
                (
                    "ip",
                    "netns",
                    "exec",
                    layout.namespace,
                    "nft",
                    "delete",
                    "table",
                    "inet",
                    NS_TABLE,
                ),
                check=False,
            )
            if not result.ok:
                _LOG.debug("namespace table delete: %s", result.stderr.strip())

        self._remove_ufw_compat()

        for family, name in (
            ("inet", HOST_GUARD_TABLE),
            ("ip", HOST_NAT_TABLE),
            ("inet", HOST_PANIC_TABLE),
        ):
            if not self._delete_table(family, name):
                errors.append(f"could not delete table {family} {name}")

        links = list_links(self.runner)
        for link in (layout.host_veth, layout.ns_veth):
            if link in links:
                result = self.runner.run(("ip", "link", "delete", link), check=False)
                if not result.ok:
                    errors.append(f"could not delete link {link}: {result.stderr.strip()}")

        if layout.namespace in list_namespaces(self.runner):
            result = self.runner.run(("ip", "netns", "delete", layout.namespace), check=False)
            if not result.ok:
                errors.append(
                    f"could not delete namespace {layout.namespace}: {result.stderr.strip()}"
                )
        return errors

    def _delete_table(self, family: str, name: str) -> bool:
        result = self.runner.run(("nft", "delete", "table", family, name), check=False)
        if result.ok:
            return True
        # "No such file or directory" is expected when the table was never
        # created or has already been removed.
        return "No such file" in result.stderr or "does not exist" in result.stderr


    def _install_ufw_compat(
        self, allowed_ips: Iterable[str], ports: Iterable[int] | None = None
    ) -> None:
        """Insert accept rules into UFW user chains when present.

        UFW's ip/ip6 filter FORWARD chains have policy drop at the same
        priority as our inet guard.  Base-chain verdicts are terminal, so an
        accept in our inet guard does not prevent UFW's ip chain from
        dropping the packet.  We add narrow allow rules for our veth to the
        UFW user-forward chains when they exist; non-veth traffic continues
        through UFW normally.
        """

        ips = tuple(allowed_ips)
        if not ips:
            return
        host_veth = self.layout.host_veth
        uplink = self.layout.uplink
        ns_ip = self.layout.namespace_ip
        ip_set = ", ".join(ips)
        port_set = ", ".join(str(p) for p in (tuple(ports) if ports else DEFAULT_PROXY_PORTS))
        comment = f'"privacyfox {self.layout.session_id}"'
        for family, chain in (("ip", "ufw-user-forward"), ("ip6", "ufw6-user-forward")):
            exists = self.runner.run(
                ("nft", "list", "chain", family, "filter", chain), check=False
            )
            if not exists.ok:
                continue
            if family == "ip6":
                rules = [
                    f"add rule {family} filter {chain} iifname {host_veth} counter drop comment {comment}",
                    f"add rule {family} filter {chain} oifname {host_veth} counter drop comment {comment}",
                ]
            else:
                rules = [
                    f"add rule {family} filter {chain} iifname {host_veth} oifname {uplink} ip saddr {ns_ip} ip daddr {{ {ip_set} }} tcp dport {{ {port_set} }} counter accept comment {comment}",
                    f"add rule {family} filter {chain} iifname {host_veth} oifname {uplink} ip saddr {ns_ip} ip daddr {{ {ip_set} }} udp dport {{ {port_set} }} counter accept comment {comment}",
                    f"add rule {family} filter {chain} oifname {host_veth} ct state established,related counter accept comment {comment}",
                    f"add rule {family} filter {chain} iifname {host_veth} counter drop comment {comment}",
                ]
            for rule in rules:
                self.runner.run(["nft", "-f", "-"], check=False, input_text=rule + "\n")

    def _remove_ufw_compat(self) -> None:
        comment = f"privacyfox {self.layout.session_id}"
        for family, chain in (("ip", "ufw-user-forward"), ("ip6", "ufw6-user-forward")):
            result = self.runner.run(
                ("nft", "-a", "list", "chain", family, "filter", chain), check=False
            )
            if not result.ok:
                continue
            handles: list[str] = []
            for line in result.stdout.splitlines():
                if comment in line and "# handle " in line:
                    handles.append(line.rsplit("# handle ", 1)[1].strip())
            for handle in reversed(handles):
                self.runner.run(
                    ("nft", "delete", "rule", family, "filter", chain, "handle", handle),
                    check=False,
                )


def cleanup_stale(runner: CommandRunner) -> list[str]:
    """Remove leftovers from a previous crash.

    Only resources whose names match privacyFox's prefixes are touched.
    Returns human-readable notes for the caller's diagnostics pane.
    """

    notes: list[str] = []
    for family, name in (
        ("inet", HOST_PANIC_TABLE),
        ("inet", HOST_GUARD_TABLE),
        ("ip", HOST_NAT_TABLE),
    ):
        result = runner.run(("nft", "delete", "table", family, name), check=False)
        if result.ok:
            notes.append(f"removed stale table {family} {name}")

    for namespace in list_namespaces(runner):
        if namespace.startswith(NAMESPACE_PREFIX):
            result = runner.run(("ip", "netns", "delete", namespace), check=False)
            if result.ok:
                notes.append(f"removed stale namespace {namespace}")

    for link in list_links(runner):
        if link.startswith((HOST_VETH_PREFIX, NS_VETH_PREFIX)):
            result = runner.run(("ip", "link", "delete", link), check=False)
            if result.ok:
                notes.append(f"removed stale link {link}")
    return notes


def allowed_ips_for(endpoints: Iterable[object]) -> tuple[str, ...]:
    """Small helper used by tests and the session builder."""

    addresses: dict[str, None] = {}
    for endpoint in endpoints:
        for ip in getattr(endpoint, "ips", ()):
            address = ipaddress.ip_address(ip)
            if address.version != 4:
                raise NetworkError(f"IPv6 endpoint is not allowed: {ip}")
            addresses.setdefault(str(address), None)
    return tuple(addresses)
