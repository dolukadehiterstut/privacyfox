"""Session orchestration.

One :class:`Session` owns the namespace, firewall, tmpfs profile, browser
process and verification result.  The helper keeps exactly one session at a
time.  Every failure path goes through :meth:`Session._cleanup`, which stops
the browser, installs the panic table, removes the links and unmounts the
tmpfs.
"""

from __future__ import annotations

import contextlib
import logging
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

from privacyfox.browsers.firefox import FirefoxLauncher, build_spec, write_spec
from privacyfox.config import SandboxMode, default_ports, resolve_profile
from privacyfox.constants import (
    IP_ECHO_ENDPOINTS,
    SYSTEM_VERIFIER_HOST,
    VERIFY_TIMEOUT_SECONDS,
)
from privacyfox.core.command import CommandRunner, SubprocessRunner
from privacyfox.core.netns import NetworkManager, detect_uplink
from privacyfox.core.profile import FingerprintPersona, SessionProfile, select_persona
from privacyfox.core.verify import compare, fetch_real_ip, read_result, wait_for_result
from privacyfox.errors import (
    ConfigError,
    ProfileError,
    SessionError,
    VerificationError,
)
from privacyfox.models import (
    ExtensionProfile,
    NetworkLayout,
    SessionPaths,
    SessionState,
    StatusSnapshot,
    VerificationResult,
)
from privacyfox.util import new_session_id

_LOG = logging.getLogger(__name__)

StatusCallback = Callable[[StatusSnapshot], None]


@dataclass(frozen=True, slots=True)
class SessionRequest:
    profile: ExtensionProfile
    uid: int
    gid: int
    host_home: Path
    host_environment: Mapping[str, str]
    firefox: Path
    runtime_dir: Path
    verifier_xpi: Path | None = None
    verifier_sha256: str | None = None
    native_host_path: Path = SYSTEM_VERIFIER_HOST
    require_verification: bool = True
    require_signature: bool = True
    mount_profile: bool = True
    fingerprint_persona: str = "random"
    sandbox: SandboxMode = "bwrap"


class Session:
    def __init__(
        self,
        request: SessionRequest,
        *,
        on_status: StatusCallback | None = None,
        runner: CommandRunner | None = None,
    ) -> None:
        self.request = request
        self.runner = runner or SubprocessRunner()
        self._on_status = on_status or (lambda _status: None)
        self._lock = threading.RLock()
        self._state = SessionState.IDLE
        self._message = "Ready"
        self._profile: ExtensionProfile = request.profile
        self._layout: NetworkLayout | None = None
        self._paths: SessionPaths | None = None
        self._profile_session: SessionProfile | None = None
        self._network: NetworkManager | None = None
        self._launcher: FirefoxLauncher | None = None
        self._real_ip: str | None = None
        self._verification: VerificationResult | None = None
        self._started_at: datetime | None = None
        self._cancel = threading.Event()
        self._finished = threading.Event()
        self._monitor_thread: threading.Thread | None = None

    # ------------------------------------------------------------------
    # Public state
    # ------------------------------------------------------------------

    @property
    def state(self) -> SessionState:
        with self._lock:
            return self._state

    @property
    def cancel_requested(self) -> bool:
        return self._cancel.is_set()

    def request_stop(self) -> None:
        """Ask a long-running start or verification to abort.

        The actual cleanup is performed by the thread that owns the session
        lock, so this method never blocks on the lock.
        """

        self._cancel.set()

    @property
    def status(self) -> StatusSnapshot:
        with self._lock:
            return self._snapshot()

    @property
    def paths(self) -> SessionPaths | None:
        return self._paths

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> StatusSnapshot:
        with self._lock:
            if self._state not in (SessionState.IDLE, SessionState.ERROR):
                raise SessionError(f"cannot start from state {self._state.value}")
            self._real_ip = None
            self._verification = None
            self._started_at = None
            self._cancel.clear()
            self._finished.clear()
            self._set_state(SessionState.PREPARING, "Preparing the sandbox")
            try:
                self._prepare_and_launch()
                return self._snapshot()
            except Exception as exc:
                self._cleanup()
                self._set_state(SessionState.ERROR, str(exc))
                raise

    def stop(self) -> StatusSnapshot:
        with self._lock:
            self._finished.set()
            if self._state is SessionState.IDLE:
                return self._snapshot()
            self._set_state(SessionState.STOPPING, "Stopping the session")
            errors = self._cleanup()
            self._cancel.clear()
            if errors:
                self._set_state(
                    SessionState.ERROR, "Stopped with errors: " + "; ".join(errors)
                )
            else:
                self._set_state(SessionState.IDLE, "Stopped")
            return self._snapshot()

    def panic(self) -> StatusSnapshot:
        with self._lock:
            self._finished.set()
            self._set_state(SessionState.ERROR, "Panic: network blocked")
            self._cleanup()
            return self._snapshot()

    def leak_test(self) -> VerificationResult:
        with self._lock:
            if self._state is not SessionState.PROTECTED or self._paths is None:
                return VerificationResult.unverified("session is not protected")
            real_ip = fetch_real_ip()
            if real_ip is None:
                result = compare(None, None, "real address could not be measured")
            else:
                self._real_ip = real_ip
                result = wait_for_result(
                    self._paths.runtime,
                    real_ip=real_ip,
                    timeout=VERIFY_TIMEOUT_SECONDS,
                    cancel=self._cancel,
                )
                if not result.tunneled:
                    exit_ip = self._fetch_exit_ip_via_namespace()
                    if exit_ip:
                        result = compare(real_ip, exit_ip, "namespace fallback check")
            self._verification = result
            if not result.tunneled:
                if self.request.require_verification:
                    self._finished.set()
                    self._set_state(SessionState.ERROR, f"Leak test failed: {result.detail}")
                    self._cleanup()
                else:
                    detail = result.detail or "unverifiable"
                    self._set_state(
                        SessionState.PROTECTED,
                        f"Protected (dev, leak test unavailable: {detail})",
                    )
            else:
                self._set_state(SessionState.PROTECTED, f"Protected via {result.exit_ip}")
            return result

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _prepare_and_launch(self) -> None:
        request = self.request
        self._check_cancel()
        persona: FingerprintPersona = select_persona(request.fingerprint_persona)
        self._real_ip = fetch_real_ip()
        if request.require_verification and self._real_ip is None:
            raise VerificationError(
                "cannot determine the real public address; verification is required "
                "and the session will not start"
            )
        self._set_state(self._state, self._message)
        self._check_cancel()

        self._profile = resolve_profile(request.profile, _resolve_host)
        allowed_ip_set = set(self._profile.all_ips())
        if not allowed_ip_set:
            raise ConfigError(
                f"profile {self._profile.slug!r} has no usable IPv4 endpoints"
            )
        allowed_ip_set.update(_diagnostic_echo_ips())
        allowed_ips = tuple(sorted(allowed_ip_set))
        ports = default_ports(self._profile)
        self._check_cancel()

        session_id = new_session_id()
        uplink = detect_uplink(self.runner)
        layout = NetworkLayout.for_session(session_id, uplink)
        paths = SessionPaths.from_root(request.runtime_dir / session_id)
        self._layout = layout
        self._paths = paths

        profile_session = SessionProfile(
            paths=paths,
            profile=self._profile,
            runner=self.runner,
            uid=request.uid,
            gid=request.gid,
            verifier_xpi=request.verifier_xpi,
            verifier_sha256=request.verifier_sha256,
            require_verifier=request.require_verification,
            require_signature=request.require_signature,
            native_host_path=request.native_host_path,
            fingerprint_persona=request.fingerprint_persona,
            persona=persona,
        )
        self._profile_session = profile_session
        profile_session.prepare(mount=request.mount_profile)
        self._check_cancel()

        network = NetworkManager(
            self.runner,
            layout,
            state_file=request.runtime_dir / "ip_forward.previous",
        )
        self._network = network
        network.create()
        network.install_firewall(allowed_ips, ports)
        self._check_cancel()

        spec = build_spec(
            layout=layout,
            paths=paths,
            firefox=request.firefox,
            uid=request.uid,
            gid=request.gid,
            host_environment=request.host_environment,
            host_home=request.host_home,
            sandbox=request.sandbox,
            persona=persona,
        )
        spec_path = paths.runtime / "launch.json"
        write_spec(spec_path, spec)
        launcher = FirefoxLauncher(spec_path, spec.error_path)
        self._launcher = launcher
        launcher.start()
        launcher.wait_started(timeout=3.0)
        self._check_cancel()

        self._started_at = datetime.now(UTC)
        self._set_state(SessionState.CONNECTING, "Firefox started; waiting for the tunnel")

        if request.require_verification:
            self._set_state(SessionState.VERIFYING, "Checking the exit address")
            result = wait_for_result(
                paths.runtime,
                real_ip=self._real_ip,
                timeout=VERIFY_TIMEOUT_SECONDS,
                cancel=self._cancel,
            )
            self._verification = result
            if not result.tunneled:
                self._set_state(SessionState.STOPPING, f"Fail closed: {result.detail}")
                self._cleanup()
                raise VerificationError(result.detail)
            self._set_state(SessionState.PROTECTED, f"Protected via {result.exit_ip}")
        else:
            self._verification = VerificationResult.unverified(
                "verification disabled by configuration"
            )
            self._set_state(
                SessionState.PROTECTED,
                "Firefox is running (leak verification disabled)",
            )

        self._start_monitor()

    def _start_monitor(self) -> None:
        """Tear the session down when Firefox exits on its own.

        The sandbox process ``exec``s ``setpriv`` and then Firefox, so waiting
        on it is equivalent to waiting for the browser.  The monitor takes the
        session lock before cleaning up so it cannot race an explicit stop.
        """

        launcher = self._launcher
        if launcher is None or launcher.process is None:
            return
        self._monitor_thread = threading.Thread(
            target=self._monitor, name="pf-monitor", daemon=True
        )
        self._monitor_thread.start()

    def _fetch_exit_ip_via_namespace(self) -> str | None:
        layout = self._layout
        if layout is None:
            return None
        ns = layout.namespace
        # Try curl first, then python urllib inside netns.
        cmds = [
            ["ip", "netns", "exec", ns, "curl", "-4", "-s", "--max-time", "5", "https://api.ipify.org?format=text"],
            ["ip", "netns", "exec", ns, "curl", "-4", "-s", "--max-time", "5", "https://ifconfig.me/ip"],
        ]
        for cmd in cmds:
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False)
            except Exception:
                continue
            if proc.returncode != 0:
                continue
            ip = proc.stdout.strip()
            try:
                import ipaddress
                addr = ipaddress.ip_address(ip)
                if addr.version == 4 and addr.is_global:
                    return str(addr)
            except Exception:
                continue
        return None

    def _maybe_refresh_exit_ip(self) -> None:
        if self._state is not SessionState.PROTECTED or self._paths is None:
            return
        if self._verification and self._verification.exit_ip:
            return
        result_path = self._paths.runtime / "verification.json"
        native = read_result(result_path)
        if native is not None and native.ip:
            verification = compare(self._real_ip, native.ip)
            if verification.tunneled:
                self._verification = verification
                self._set_state(SessionState.PROTECTED, f"Protected via {verification.exit_ip}")
                return
        # Fallback: direct check through namespace (root helper).
        now = time.monotonic()
        last = getattr(self, "_last_exit_ip_check", 0.0)
        if now - last < 10.0:
            return
        self._last_exit_ip_check = now
        exit_ip = self._fetch_exit_ip_via_namespace()
        if exit_ip:
            verification = compare(self._real_ip, exit_ip)
            if verification.tunneled:
                self._verification = verification
                self._set_state(SessionState.PROTECTED, f"Protected via {verification.exit_ip}")

    def _monitor(self) -> None:
        launcher = self._launcher
        if launcher is None or launcher.process is None:
            return
        process = launcher.process
        poll = getattr(process, "poll", None)
        if poll is None:
            with contextlib.suppress(Exception):
                process.wait()
        else:
            while True:
                with self._lock:
                    if self._finished.is_set() or self._state in (
                        SessionState.IDLE,
                        SessionState.STOPPING,
                        SessionState.ERROR,
                    ):
                        return
                    self._maybe_refresh_exit_ip()
                if poll() is not None:
                    break
                time.sleep(2)
        with self._lock:
            if self._finished.is_set() or self._state in (
                SessionState.IDLE,
                SessionState.STOPPING,
                SessionState.ERROR,
            ):
                return
            self._finished.set()
            self._set_state(
                SessionState.STOPPING, "Firefox exited; removing the sandbox"
            )
            errors = self._cleanup()
            if errors:
                self._set_state(
                    SessionState.ERROR,
                    "Firefox exited; cleanup errors: " + "; ".join(errors),
                )
            else:
                self._set_state(SessionState.IDLE, "Firefox exited; session closed")

    def _check_cancel(self) -> None:
        if self._cancel.is_set():
            raise SessionError("cancelled")

    def _cleanup(self) -> list[str]:
        errors: list[str] = []

        launcher, self._launcher = self._launcher, None
        if launcher is not None:
            try:
                launcher.stop()
            except Exception as exc:  # pragma: no cover - defensive
                errors.append(f"stop browser: {exc}")

        network, self._network = self._network, None
        if network is not None:
            try:
                network.teardown()
            except Exception as exc:
                errors.append(f"teardown network: {exc}")

        profile_session, self._profile_session = self._profile_session, None
        if profile_session is not None:
            try:
                profile_session.cleanup()
            except Exception as exc:
                errors.append(f"remove profile: {exc}")

        return errors

    def _set_state(self, state: SessionState, message: str) -> None:
        self._state = state
        self._message = message
        snapshot = self._snapshot()
        try:
            self._on_status(snapshot)
        except Exception as exc:  # pragma: no cover - callback must not break the session
            _LOG.debug("status callback failed: %s", exc)

    def _snapshot(self) -> StatusSnapshot:
        return StatusSnapshot(
            state=self._state,
            message=self._message,
            profile_slug=self._profile.slug,
            profile_name=self._profile.name,
            real_ip=self._real_ip,
            exit_ip=self._verification.exit_ip if self._verification else None,
            started_at=self._started_at,
            verification=self._verification,
        )


def _diagnostic_echo_ips() -> list[str]:
    """Resolve IP-echo endpoints so the in-browser homepage can show exit IP.

    These are best-effort diagnostics; failure to resolve must not block the
    session.  Traffic to them still goes through the namespace/firewall and,
    when a VPN proxy is active, through the VPN.
    """

    ips: list[str] = []
    for url in IP_ECHO_ENDPOINTS:
        host = urlparse(url).hostname
        if not host:
            continue
        try:
            infos = socket.getaddrinfo(
                host, None, family=socket.AF_INET, type=socket.SOCK_STREAM
            )
        except socket.gaierror as exc:
            _LOG.debug("cannot resolve diagnostic endpoint %s: %s", host, exc)
            continue
        ips.extend(str(info[4][0]) for info in infos)
    return ips


def _resolve_host(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(
            host, None, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise ProfileError(f"cannot resolve {host!r}: {exc}") from exc
    return [str(info[4][0]) for info in infos]
