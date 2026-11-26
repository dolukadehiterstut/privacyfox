"""Privileged sandbox hand-off.

This module is executed as root by the helper.  It performs exactly four
privileged operations and then gets out of the way:

1. create a private mount namespace and stop mount propagation;
2. join the session network namespace;
3. bind-mount the pinned hosts file, resolver, policy and timezone;
4. exec ``setpriv`` to drop to the calling user and start Firefox.

The parent-death signal is set before the exec so Firefox cannot outlive the
helper.  Any failure is written to the session's tmpfs and the process exits
non-zero; the helper treats that as a failed start.
"""

from __future__ import annotations

import ctypes
import json
import os
import signal
import sys
import traceback
from collections.abc import Mapping
from pathlib import Path
from typing import Any

CLONE_NEWNS = 0x00020000
CLONE_NEWNET = 0x40000000
MS_RDONLY = 1
MS_REMOUNT = 32
MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
PR_SET_PDEATHSIG = 1
PR_SET_NO_NEW_PRIVS = 38

_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.mount.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_ulong,
    ctypes.c_char_p,
]
_LIBC.mount.restype = ctypes.c_int
_LIBC.unshare.argtypes = [ctypes.c_int]
_LIBC.unshare.restype = ctypes.c_int
_LIBC.setns.argtypes = [ctypes.c_int, ctypes.c_int]
_LIBC.setns.restype = ctypes.c_int
_LIBC.prctl.argtypes = [
    ctypes.c_int,
    ctypes.c_ulong,
    ctypes.c_ulong,
    ctypes.c_ulong,
    ctypes.c_ulong,
]
_LIBC.prctl.restype = ctypes.c_int


def _fail(what: str) -> None:
    errno = ctypes.get_errno()
    raise OSError(errno, f"{what}: {os.strerror(errno)}")


def _mount(
    source: str | None,
    target: str,
    fstype: str | None,
    flags: int,
    data: str | None,
) -> None:
    result = _LIBC.mount(
        source.encode() if source else None,
        target.encode(),
        fstype.encode() if fstype else None,
        ctypes.c_ulong(flags),
        data.encode() if data else None,
    )
    if result != 0:
        _fail(f"mount({source!r}, {target!r})")


def _bind_ro(source: str | Path, target: str | Path) -> None:
    src = Path(source)
    dst = Path(target)
    if not src.exists():
        raise FileNotFoundError(f"bind source does not exist: {src}")
    if not dst.exists():
        if src.is_dir():
            dst.mkdir(parents=True, exist_ok=True)
        else:
            dst.touch(exist_ok=True)
    rec = MS_REC if src.is_dir() else 0
    _mount(str(src), str(dst), None, MS_BIND | rec, None)
    _mount(None, str(dst), None, MS_BIND | MS_REMOUNT | MS_RDONLY | rec, None)


def _unshare(flags: int) -> None:
    if _LIBC.unshare(flags) != 0:
        _fail("unshare")


def _setns(fd: int, flags: int) -> None:
    if _LIBC.setns(fd, flags) != 0:
        _fail("setns")


def _prctl(option: int, value: int) -> None:
    if _LIBC.prctl(option, ctypes.c_ulong(value), 0, 0, 0) != 0:
        _fail("prctl")


def _bind_configuration(spec: Mapping[str, Any]) -> None:
    _bind_ro(spec["hosts"], "/etc/hosts")
    _bind_ro(spec["resolv_conf"], "/etc/resolv.conf")
    _bind_ro(spec["policies_dir"], "/etc/firefox/policies")

    utc = Path("/usr/share/zoneinfo/UTC")
    if utc.exists():
        _bind_ro(utc, "/etc/localtime")
    if Path("/etc/machine-id").exists():
        _bind_ro("/dev/null", "/etc/machine-id")
    if Path("/etc/hostname").exists():
        _bind_ro("/dev/null", "/etc/hostname")


def _setpriv_argv(spec: Mapping[str, Any]) -> list[str]:
    return [
        "setpriv",
        "--reuid",
        str(spec["uid"]),
        "--regid",
        str(spec["gid"]),
        "--init-groups",
        "--no-new-privs",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--bounding-set=-all",
        "--pdeathsig",
        "KILL",
        "--",
        *[str(item) for item in spec["argv"]],
    ]


def run(spec: Mapping[str, Any]) -> None:
    expected_parent = int(spec["parent_pid"])
    ppid = os.getppid()
    if ppid != expected_parent:
        # Allow a launcher wrapper such as strace between helper and sandbox.
        try:
            stat = Path(f"/proc/{ppid}/stat").read_text(encoding="utf-8")
            grandparent = int(stat.rsplit(") ", 1)[1].split()[1])
        except Exception:
            grandparent = -1
        if grandparent != expected_parent:
            raise RuntimeError("helper exited before the sandbox could start")

    netns_path = Path(spec["netns_path"])
    fd = os.open(netns_path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        _unshare(CLONE_NEWNS)
        _mount(None, "/", None, MS_REC | MS_PRIVATE, None)
        _setns(fd, CLONE_NEWNET)
    finally:
        os.close(fd)

    _bind_configuration(spec)

    environment = {str(key): str(value) for key, value in spec["environment"].items()}
    _prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
    _prctl(PR_SET_NO_NEW_PRIVS, 1)
    ppid = os.getppid()
    if ppid != expected_parent:
        try:
            stat = Path(f"/proc/{ppid}/stat").read_text(encoding="utf-8")
            grandparent = int(stat.rsplit(") ", 1)[1].split()[1])
        except Exception:
            grandparent = -1
        if grandparent != expected_parent:
            raise RuntimeError("helper exited during sandbox setup")

    os.execvpe("setpriv", _setpriv_argv(spec), environment)


def _write_error(spec: Mapping[str, Any], message: str) -> None:
    target = spec.get("error_path")
    if not isinstance(target, str):
        return
    try:
        path = Path(target)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(message, encoding="utf-8")
        path.chmod(0o600)
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) != 1:
        print("usage: python -m privacyfox.browsers.sandbox SPEC", file=sys.stderr)
        return 2
    spec_path = Path(arguments[0])
    spec: dict[str, Any] = {}
    try:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        spec_path.unlink(missing_ok=True)
        run(spec)
    except Exception as exc:
        _write_error(spec, f"{type(exc).__name__}: {exc}\n\n{traceback.format_exc()}")
        print(f"privacyfox sandbox: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised as a subprocess
    raise SystemExit(main())
