"""Pure construction of the bubblewrap argv used by the Firefox launcher.

This module does not touch the filesystem or start processes.  Keeping argv
construction pure makes the security boundary easy to unit test: the
privileged launcher only resolves the binary and executes the exact argv
produced here.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath

from privacyfox.errors import ConfigError

XAUTHORITY_IN_SANDBOX = "/privacyfox-xauth"

# Paths that must never be visible from the browser.  ``/run`` is mounted
# read-only instead: the session tmpfs needs to stay writable for the verifier.
_MASKED_PATHS = ("/home", "/root", "/var", "/srv", "/mnt", "/media", "/run/user")


def _absolute_posix(value: str | Path, label: str) -> PurePosixPath:
    path = PurePosixPath(str(value))
    if not path.is_absolute() or ".." in path.parts:
        raise ConfigError(f"{label} must be an absolute path without '..': {value}")
    return path


def _display_number(display: str) -> int:
    value = display.strip()
    if not value.startswith(":"):
        raise ConfigError("DISPLAY must be a local display such as ':0'")
    number = value[1:].split(".", 1)[0]
    if not number.isdigit():
        raise ConfigError(f"invalid local DISPLAY value: {display!r}")
    return int(number)


def display_sources(
    environment: Mapping[str, str],
) -> tuple[Path | None, Path | None]:
    """Choose the single display socket that may enter the sandbox.

    Returns ``(x11_socket, wayland_socket)``.  Native Wayland wins when it is
    explicitly requested; otherwise an X11 socket is used.  Only one socket is
    returned so that no entire ``/run/user`` or ``/tmp/.X11-unix`` directory is
    exposed.
    """

    runtime = environment.get("XDG_RUNTIME_DIR", "").strip()
    wayland = environment.get("WAYLAND_DISPLAY", "").strip()
    moz_wayland = environment.get("MOZ_ENABLE_WAYLAND", "").strip().lower()

    if wayland and runtime and moz_wayland != "0":
        candidate = (
            PurePosixPath(wayland)
            if wayland.startswith("/")
            else _absolute_posix(runtime, "XDG_RUNTIME_DIR") / wayland
        )
        if ".." in candidate.parts:
            raise ConfigError(f"invalid WAYLAND_DISPLAY path: {wayland!r}")
        return None, Path(str(candidate))

    display = environment.get("DISPLAY", "").strip()
    if display:
        return Path(f"/tmp/.X11-unix/X{_display_number(display)}"), None
    return None, None


def _masked_paths(host_home: PurePosixPath) -> list[str]:
    paths = list(_MASKED_PATHS)
    value = str(host_home)
    covered = any(value == path or value.startswith(f"{path}/") for path in paths)
    if not covered:
        paths.append(value)
    return paths


def _add_directories(args: list[str], path: str | Path | PurePosixPath, *, parent: bool) -> None:
    """Add ``--dir`` entries for path components below a private filesystem."""

    pure_path = PurePosixPath(str(path))
    target = pure_path.parent if parent else pure_path
    current = PurePosixPath("/")
    for part in target.parts[1:]:
        current = current / part
        value = str(current)
        if value in {"/run/user", "/tmp"}:
            continue
        args.extend(("--dir", value))


def build_bwrap_argv(
    *,
    bwrap: str,
    host_home: str | Path,
    profile: str | Path,
    session_root: str | Path,
    environment: Mapping[str, str],
    command: Sequence[str],
    xauthority: str | Path | None = None,
) -> list[str]:
    """Build a fail-closed bubblewrap command line.

    Bubblewrap resolves bind sources from the host before it switches into the
    new root, so host paths under masked directories can be remounted at their
    original destinations after the private filesystems are installed.
    """

    if not command:
        raise ConfigError("bubblewrap requires a command")
    home_path = _absolute_posix(host_home, "home")
    profile_path = _absolute_posix(profile, "profile")
    session_path = _absolute_posix(session_root, "session_root")
    x11_socket, wayland_socket = display_sources(environment)
    xauth_path = None if xauthority is None else _absolute_posix(xauthority, "XAUTHORITY")

    args = [
        bwrap,
        "--unshare-user",
        "--unshare-pid",
        "--die-with-parent",
        "--new-session",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--chdir",
        "/tmp",
    ]

    # Read-only system directories.  Arch-style symlinks keep /bin, /lib and
    # /lib64 usable without exposing host-owned writable paths.
    args.extend(("--ro-bind", "/usr", "/usr"))
    args.extend(("--symlink", "usr/bin", "/bin"))
    args.extend(("--symlink", "usr/lib", "/lib"))
    args.extend(("--symlink", "usr/lib", "/lib64"))
    for directory in ("/etc", "/opt", "/sys", "/run"):
        args.extend(("--ro-bind-try", directory, directory))

    # Private, throw-away filesystems.  No host home, runtime dir, /tmp or
    # writable system state is visible to the browser.
    for directory in _masked_paths(home_path):
        args.extend(("--tmpfs", directory))
    args.extend(
        (
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/dev/shm",
            "--tmpfs",
            "/tmp",
        )
    )

    # Remount the session tmpfs and its profile writable at their original
    # paths.  The verifier native host uses those paths to publish its result.
    args.extend(("--bind", str(session_path), str(session_path)))
    args.extend(("--bind", str(profile_path), str(profile_path)))

    if x11_socket is not None:
        _add_directories(args, x11_socket, parent=True)
        args.extend(("--ro-bind", str(x11_socket), str(x11_socket)))
    elif wayland_socket is not None:
        _add_directories(args, wayland_socket, parent=True)
        args.extend(("--ro-bind", str(wayland_socket), str(wayland_socket)))
    if xauth_path is not None:
        args.extend(("--ro-bind", str(xauth_path), XAUTHORITY_IN_SANDBOX))

    args.append("--")
    args.extend(str(item) for item in command)
    return args
