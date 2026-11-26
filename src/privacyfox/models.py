"""Immutable data structures shared across the project.

The GUI, the CLI, the privileged helper and the tests all speak the same
small vocabulary.  Keeping these objects frozen makes it obvious that a
running session cannot be mutated from a widget callback or a signal handler.
"""

from __future__ import annotations

import enum
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from privacyfox.constants import (
    HOST_IP,
    HOST_VETH_PREFIX,
    LINK_PREFIX,
    NAMESPACE_IP,
    NAMESPACE_PREFIX,
    NS_VETH_PREFIX,
    SESSION_SUBDIRS,
)


class SessionState(enum.Enum):
    """States exposed to the UI.

    The network is fail-closed: anything other than ``PROTECTED`` means the
    browser either is not running or is running inside a namespace whose
    egress rules have not been verified yet.
    """

    IDLE = "idle"
    PREPARING = "preparing"
    CONNECTING = "connecting"
    VERIFYING = "verifying"
    PROTECTED = "protected"
    STOPPING = "stopping"
    ERROR = "error"


class Tone(enum.Enum):
    """Semantic colour used by the GUI status pill."""

    NEUTRAL = "neutral"
    WARNING = "warning"
    DANGER = "danger"
    SUCCESS = "success"


@dataclass(frozen=True, slots=True)
class Endpoint:
    """A host that the extension must be able to reach.

    ``ips`` is filled in by host-side resolution *before* the sandbox is
    locked down.  Inside the namespace the hostname resolves from
    ``/etc/hosts``; no DNS packet ever leaves the sandbox.
    """

    host: str
    ips: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()

    def with_ips(self, ips: tuple[str, ...]) -> Endpoint:
        return Endpoint(host=self.host, ips=ips, ports=self.ports)


@dataclass(frozen=True, slots=True)
class ExtensionProfile:
    """A declarative description of one browser VPN extension.

    Profiles are data, not code.  A profile names the extension, pins the
    XPI digest, lists the endpoints the extension needs, and supplies the
    enterprise-policy preferences and managed storage it expects.
    """

    slug: str
    name: str
    addon_id: str
    description: str
    homepage: str
    xpi: Path | None
    xpi_sha256: str | None
    requires_account: bool
    auto_start: bool
    endpoints: tuple[Endpoint, ...]
    preferences: Mapping[str, Any] = field(default_factory=dict)
    managed_storage: Mapping[str, Any] | None = None
    notes: str = ""
    source: Path | None = None

    def all_ips(self) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for endpoint in self.endpoints:
            for ip in endpoint.ips:
                seen.setdefault(ip, None)
        return tuple(seen)

    def dns_map(self) -> dict[str, str]:
        mapping: dict[str, str] = {}
        for endpoint in self.endpoints:
            if endpoint.ips:
                mapping[endpoint.host] = endpoint.ips[0]
        return mapping

    def ports(self) -> tuple[int, ...]:
        seen: dict[int, None] = {}
        for endpoint in self.endpoints:
            for port in endpoint.ports:
                seen.setdefault(port, None)
        return tuple(sorted(seen))


@dataclass(frozen=True, slots=True)
class NetworkLayout:
    """Names and addresses for one sandbox.

    Interface names are derived from the session id rather than the profile
    so that two consecutive runs cannot collide by accident.
    """

    session_id: str
    namespace: str
    host_veth: str
    ns_veth: str
    host_ip: str = HOST_IP
    namespace_ip: str = NAMESPACE_IP
    link_prefix: int = LINK_PREFIX
    uplink: str = ""

    @classmethod
    def for_session(cls, session_id: str, uplink: str) -> NetworkLayout:
        if len(session_id) != 8 or any(c not in "0123456789abcdef" for c in session_id):
            raise ValueError("session id must be eight lowercase hex characters")
        return cls(
            session_id=session_id,
            namespace=f"{NAMESPACE_PREFIX}{session_id}",
            host_veth=f"{HOST_VETH_PREFIX}{session_id}",
            ns_veth=f"{NS_VETH_PREFIX}{session_id}",
            uplink=uplink,
        )

    @property
    def network(self) -> str:
        return f"{self.host_ip}/{self.link_prefix}"

    @property
    def namespace_network(self) -> str:
        return f"{self.namespace_ip}/{self.link_prefix}"


@dataclass(frozen=True, slots=True)
class SessionPaths:
    """Every directory that Firefox is allowed to touch."""

    root: Path
    home: Path
    profile: Path
    runtime: Path
    cache: Path
    tmp: Path
    policies: Path
    logs: Path
    hosts: Path
    resolv_conf: Path

    @classmethod
    def from_root(cls, root: Path) -> SessionPaths:
        children = {name: root / name for name in SESSION_SUBDIRS}
        return cls(
            root=root,
            home=children["home"],
            profile=children["profile"],
            runtime=children["runtime"],
            cache=children["cache"],
            tmp=children["tmp"],
            policies=children["policies"],
            logs=children["logs"],
            hosts=children["home"] / ".hosts",
            resolv_conf=children["home"] / ".resolv.conf",
        )

    def directories(self) -> tuple[Path, ...]:
        return (
            self.root,
            self.home,
            self.profile,
            self.runtime,
            self.cache,
            self.tmp,
            self.policies,
            self.logs,
        )


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Outcome of comparing the real address with the tunneled address."""

    real_ip: str | None
    exit_ip: str | None
    tunneled: bool
    checked_at: datetime
    detail: str = ""

    @classmethod
    def unverified(cls, detail: str) -> VerificationResult:
        return cls(
            real_ip=None,
            exit_ip=None,
            tunneled=False,
            checked_at=datetime.now(UTC),
            detail=detail,
        )


@dataclass(frozen=True, slots=True)
class StatusSnapshot:
    """Everything the GUI needs to render the current state."""

    state: SessionState
    message: str
    profile_slug: str | None = None
    profile_name: str | None = None
    real_ip: str | None = None
    exit_ip: str | None = None
    started_at: datetime | None = None
    verification: VerificationResult | None = None

    @property
    def tone(self) -> Tone:
        if self.state is SessionState.PROTECTED:
            return Tone.SUCCESS
        if self.state is SessionState.ERROR:
            return Tone.DANGER
        if self.state in (SessionState.CONNECTING, SessionState.VERIFYING):
            return Tone.WARNING
        return Tone.NEUTRAL
