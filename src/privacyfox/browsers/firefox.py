"""Build the launch specification for Firefox.

The helper never runs Firefox directly.  It writes a small JSON spec into the
session tmpfs and starts :mod:`privacyfox.browsers.sandbox` as root.  That
module creates a private mount namespace, joins the session network
namespace, bind-mounts the pinned configuration, drops privileges with
``setpriv`` and execs Firefox.

Keeping the specification in a file avoids long, error-prone command lines
and means the privileged part can be reviewed as one small module.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import shutil
import signal
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from privacyfox.browsers import bwrap
from privacyfox.config import SandboxMode
from privacyfox.constants import (
    ENV_SESSION_DIR,
    FIXED_LANGUAGE,
    FIXED_LOCALE,
    FIXED_TIMEZONE,
    TERM_GRACE_SECONDS,
)
from privacyfox.core.profile import FingerprintPersona
from privacyfox.errors import DependencyError, ProfileError
from privacyfox.models import NetworkLayout, SessionPaths

_LOG = logging.getLogger(__name__)

_POLICY_TARGET = Path("/etc/firefox/policies")


@dataclass(frozen=True, slots=True)
class LaunchSpec:
    netns_path: Path
    uid: int
    gid: int
    parent_pid: int
    firefox: Path
    profile_dir: Path
    policies_dir: Path
    hosts: Path
    resolv_conf: Path
    error_path: Path
    environment: Mapping[str, str]
    argv: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "netns_path": str(self.netns_path),
            "uid": self.uid,
            "gid": self.gid,
            "parent_pid": self.parent_pid,
            "firefox": str(self.firefox),
            "profile_dir": str(self.profile_dir),
            "policies_dir": str(self.policies_dir),
            "hosts": str(self.hosts),
            "resolv_conf": str(self.resolv_conf),
            "error_path": str(self.error_path),
            "environment": dict(self.environment),
            "argv": list(self.argv),
        }


def build_environment(
    host: Mapping[str, str],
    paths: SessionPaths,
    *,
    host_home: Path | None = None,
    username: str = "privacyfox",
    sandbox: SandboxMode = "bwrap",
    persona: FingerprintPersona | None = None,
) -> dict[str, str]:
    """Return a deliberately small environment for Firefox.

    Display access is the only host capability that survives.  Audio, DBus,
    the SSH agent, the user's real home and every XDG directory are removed.
    The persona supplies the timezone and locale environment; the same persona
    object must also be used for ``user.js``.
    """

    environment_locale = persona.environment_locale if persona else FIXED_LOCALE
    environment_languages = persona.environment_languages if persona else FIXED_LANGUAGE
    timezone = persona.timezone if persona else FIXED_TIMEZONE
    env: dict[str, str] = {
        "HOME": str(paths.home),
        "XDG_CACHE_HOME": str(paths.cache),
        "XDG_CONFIG_HOME": str(paths.home / ".config"),
        "XDG_DATA_HOME": str(paths.home / ".local" / "share"),
        "XDG_STATE_HOME": str(paths.home / ".local" / "state"),
        "TMPDIR": str(paths.tmp),
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "SHELL": "/bin/sh",
        "USER": username,
        "LOGNAME": username,
        "LANG": environment_locale,
        "LC_ALL": environment_locale,
        "LANGUAGE": environment_languages,
        "TZ": timezone,
        "MOZ_CRASHREPORTER": "0",
        "MOZ_CRASHREPORTER_DISABLE": "1",
        "MOZ_CRASHREPORTER_URL": "",
        "MOZ_DISABLE_AUTO_SAFE_MODE": "1",
        "MOZ_APP_LAUNCHER": "privacyfox",
        "MOZ_LEGACY_PROFILES": "1",
        ENV_SESSION_DIR: str(paths.root),
    }

    wayland = bool(host.get("WAYLAND_DISPLAY"))
    if wayland:
        env["WAYLAND_DISPLAY"] = host["WAYLAND_DISPLAY"]
        env["MOZ_ENABLE_WAYLAND"] = "1"
        env["GDK_BACKEND"] = "wayland"
    else:
        env["MOZ_ENABLE_WAYLAND"] = "0"
        env["GDK_BACKEND"] = "x11"

    if host.get("DISPLAY"):
        env["DISPLAY"] = host["DISPLAY"]

    runtime = host.get("XDG_RUNTIME_DIR")
    if runtime and Path(runtime).is_dir():
        # /run/user/<uid> is a tmpfs.  Keeping it lets Wayland and the
        # compositor work without exposing persistent storage.
        env["XDG_RUNTIME_DIR"] = runtime
    else:
        env["XDG_RUNTIME_DIR"] = str(paths.runtime)

    xauthority = host.get("XAUTHORITY")
    if not xauthority and host_home is not None:
        candidate = host_home / ".Xauthority"
        if candidate.is_file():
            xauthority = str(candidate)
    if xauthority:
        # In bwrap mode the file is bind-mounted at a sandbox path; the real
        # home is never mounted.
        env["XAUTHORITY"] = (
            bwrap.XAUTHORITY_IN_SANDBOX if sandbox == "bwrap" else xauthority
        )
    if sandbox == "none":
        for key in ("DBUS_SESSION_BUS_ADDRESS", "AT_SPI_BUS_ADDRESS"):
            if host.get(key):
                env[key] = host[key]

    return env


def build_argv(firefox: Path, profile_dir: Path) -> tuple[str, ...]:
    homepage = profile_dir / "homepage.html"
    start_url = homepage.as_uri() if homepage.is_file() else "about:blank"
    return (
        str(firefox),
        "--profile",
        str(profile_dir),
        "--no-remote",
        "--new-instance",
        start_url,
    )


def build_spec(
    *,
    layout: NetworkLayout,
    paths: SessionPaths,
    firefox: Path,
    uid: int,
    gid: int,
    host_environment: Mapping[str, str],
    host_home: Path | None = None,
    parent_pid: int | None = None,
    sandbox: SandboxMode = "bwrap",
    persona: FingerprintPersona | None = None,
) -> LaunchSpec:
    if not firefox.is_file() or not os.access(firefox, os.X_OK):
        raise ProfileError(f"Firefox executable is not usable: {firefox}")
    if not _POLICY_TARGET.exists():
        raise ProfileError(
            f"{_POLICY_TARGET} does not exist; install the privacyfox package so "
            "the enterprise policy directory is created"
        )
    environment = build_environment(
        host_environment, paths, host_home=host_home, sandbox=sandbox, persona=persona
    )
    command = build_argv(firefox, paths.profile)
    if sandbox == "bwrap":
        bwrap_binary = shutil.which("bwrap")
        if bwrap_binary is None:
            raise DependencyError(
                "bubblewrap (bwrap) is required for the filesystem sandbox; "
                "install it or set PRIVACYFOX_SANDBOX=none explicitly"
            )
        real_home = host_home or Path.home()
        xauthority = host_environment.get("XAUTHORITY")
        if not xauthority:
            candidate = real_home / ".Xauthority"
            xauthority = str(candidate) if candidate.is_file() else None
        argv = tuple(
            bwrap.build_bwrap_argv(
                bwrap=bwrap_binary,
                host_home=real_home,
                profile=paths.profile,
                session_root=paths.root,
                environment=environment,
                command=command,
                xauthority=xauthority,
            )
        )
    else:
        _LOG.warning(
            "filesystem sandbox disabled by PRIVACYFOX_SANDBOX=none; the real "
            "home directory is not hidden"
        )
        argv = command
    return LaunchSpec(
        netns_path=Path("/run/netns") / layout.namespace,
        uid=uid,
        gid=gid,
        parent_pid=parent_pid if parent_pid is not None else os.getpid(),
        firefox=firefox,
        profile_dir=paths.profile,
        policies_dir=paths.policies,
        hosts=paths.hosts,
        resolv_conf=paths.resolv_conf,
        error_path=paths.runtime / "launch.error",
        environment=environment,
        argv=argv,
    )


def write_spec(path: Path, spec: LaunchSpec) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(spec.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        path.chmod(0o600)
    except OSError as exc:
        raise ProfileError(f"cannot write launch specification: {exc}") from exc


class FirefoxLauncher:
    """Start, watch and stop the sandboxed browser process."""

    def __init__(self, spec_path: Path, error_path: Path) -> None:
        self.spec_path = spec_path
        self.error_path = error_path
        self._process: subprocess.Popen[bytes] | None = None
        self._stderr_file: Any = None

    @property
    def process(self) -> subprocess.Popen[bytes] | None:
        return self._process

    def start(self) -> subprocess.Popen[bytes]:
        if self._process is not None and self._process.poll() is None:
            raise ProfileError("Firefox is already running for this session")
        with contextlib.suppress(OSError):
            self.error_path.unlink(missing_ok=True)
        sandbox_cmd = [sys.executable, "-m", "privacyfox.browsers.sandbox", str(self.spec_path)]
        strace = shutil.which("strace")
        cmd = (
            [strace, "-f", "-e", "trace=none", "-o", "/dev/null", "--", *sandbox_cmd]
            if strace
            else sandbox_cmd
        )
        try:
            process = subprocess.Popen(
                cmd,
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                env=os.environ.copy(),
            )
        except OSError as exc:
            raise ProfileError(f"cannot start sandbox launcher: {exc}") from exc
        self._process = process
        return process

    def wait_started(self, timeout: float = 2.0) -> None:
        """Give the sandbox a moment to fail, and surface its error."""

        if self._process is None:
            raise ProfileError("Firefox has not been started")
        try:
            returncode = self._process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return
        detail = self.read_error() or f"sandbox exited with status {returncode}"
        raise ProfileError(detail)

    def read_error(self) -> str:
        try:
            return self.error_path.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def is_running(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def stop(self, grace: float = TERM_GRACE_SECONDS) -> None:
        process = self._process
        if process is None:
            self._close_stderr()
            return
        if process.poll() is not None:
            self._process = None
            self._close_stderr()
            return
        with contextlib.suppress(ProcessLookupError):
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
        try:
            process.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            try:
                process.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                _LOG.error("Firefox did not exit after SIGKILL")
        self._process = None
        self._close_stderr()

    def _close_stderr(self) -> None:
        if self._stderr_file is not None:
            with contextlib.suppress(OSError):
                self._stderr_file.close()
            self._stderr_file = None
