"""The privileged helper.

The GUI starts this program with ``pkexec`` and speaks the line protocol in
:mod:`privacyfox.helper.protocol` over stdin/stdout.  The helper keeps one
session at a time, reloads extension profiles on every start, and refuses to
run if another helper already holds the runtime lock.

It never writes logs to disk.  Diagnostics are kept in the in-memory ring
buffer and can be requested by the GUI.
"""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import queue
import re
import shutil
import signal
import sys
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any, TextIO

try:
    import fcntl
except ImportError:  # Windows: helper daemon is Linux-only.
    fcntl = None  # type: ignore[assignment]

try:
    import pwd
except ImportError:  # Windows: helper daemon is Linux-only.
    pwd = None  # type: ignore[assignment]

from privacyfox import logging as pf_logging
from privacyfox.config import ProfileCatalog, Settings
from privacyfox.core.command import SubprocessRunner
from privacyfox.core.netns import cleanup_stale
from privacyfox.core.session import Session, SessionRequest
from privacyfox.errors import HelperError, PrivacyFoxError
from privacyfox.helper.protocol import (
    decode,
    encode,
    error_response,
    log_event,
    ok_response,
    status_event,
    status_payload,
    verification_event,
)
from privacyfox.models import SessionState, StatusSnapshot, VerificationResult

_LOG = logging.getLogger(__name__)
_SESSION_DIR_RE = re.compile(r"^[0-9a-f]{8}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ENV_ALLOWLIST = frozenset({"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR"})
_DISPLAY_RE = re.compile(r"^[A-Za-z0-9._:,-]{1,128}$")


class HelperServer:
    def __init__(
        self,
        settings: Settings,
        *,
        uid: int | None = None,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        self.settings = settings
        self.runner = SubprocessRunner()
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self._write_lock = threading.Lock()
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._stop = threading.Event()
        self._catalog = ProfileCatalog.load(settings.profile_dirs)
        self._session: Session | None = None
        self._session_thread: threading.Thread | None = None
        self._leak_thread: threading.Thread | None = None
        self._uid, self._gid, self._home = _resolve_user(uid)

    # ------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------

    def serve(self) -> None:
        self._install_signals()
        reader = threading.Thread(target=self._read_stdin, name="pf-stdin", daemon=True)
        reader.start()
        _LOG.info("helper ready for uid %s", self._uid)
        try:
            while not self._stop.is_set():
                try:
                    line = self._queue.get(timeout=0.5)
                except queue.Empty:
                    continue
                if line is None:
                    break
                if line.strip():
                    self._handle_line(line)
        finally:
            self._shutdown()

    def _read_stdin(self) -> None:
        try:
            for line in self.stdin:
                self._queue.put(line)
        except (OSError, ValueError):
            pass
        finally:
            self._queue.put(None)

    def _install_signals(self) -> None:
        def handler(_signum: int, _frame: object) -> None:
            self._stop.set()

        signal.signal(signal.SIGTERM, handler)
        signal.signal(signal.SIGINT, handler)

    def _shutdown(self) -> None:
        session = self._session
        if session is None:
            return
        if self._session_thread is not None and self._session_thread.is_alive():
            session.request_stop()
            self._session_thread.join(timeout=30.0)
        if self._leak_thread is not None and self._leak_thread.is_alive():
            session.request_stop()
            self._leak_thread.join(timeout=30.0)
        try:
            session.stop()
        except Exception as exc:  # pragma: no cover - last-ditch cleanup
            _LOG.error("final session stop failed: %s", exc)

    # ------------------------------------------------------------------
    # Commands
    # ------------------------------------------------------------------

    def _handle_line(self, line: str) -> None:
        try:
            payload = decode(line)
        except HelperError as exc:
            self._write(error_response(0, str(exc)))
            return

        request_id = payload.get("id")
        if isinstance(request_id, bool) or not isinstance(request_id, int):
            self._write(error_response(0, "request id must be an integer"))
            return
        command = payload.get("command")
        if not isinstance(command, str):
            self._write(error_response(request_id, "command must be a string"))
            return

        try:
            handler = {
                "ping": self._handle_ping,
                "start": self._handle_start,
                "stop": self._handle_stop,
                "status": self._handle_status,
                "leak_test": self._handle_leak_test,
                "logs": self._handle_logs,
                "shutdown": self._handle_shutdown,
            }.get(command)
            if handler is None:
                raise HelperError(f"unknown command: {command}")
            handler(request_id, payload)
        except PrivacyFoxError as exc:
            self._write(error_response(request_id, str(exc)))
        except Exception as exc:  # pragma: no cover - defensive boundary
            _LOG.exception("command %s failed", command)
            self._write(error_response(request_id, f"internal error: {exc}"))

    def _handle_ping(self, request_id: int, _payload: dict[str, Any]) -> None:
        self._write(ok_response(request_id, {"pong": True, "uid": self._uid}))

    def _handle_status(self, request_id: int, _payload: dict[str, Any]) -> None:
        session = self._session
        snapshot = session.status if session is not None else _idle_snapshot()
        self._write(ok_response(request_id, status_payload(snapshot)))

    def _handle_start(self, request_id: int, payload: dict[str, Any]) -> None:
        if self._session_thread is not None and self._session_thread.is_alive():
            raise HelperError("a session is already starting")
        if self._session is not None and self._session.state not in (
            SessionState.IDLE,
            SessionState.ERROR,
        ):
            raise HelperError("a session is already running")
        if self._leak_thread is not None and self._leak_thread.is_alive():
            raise HelperError("a leak test is still running")

        slug = payload.get("profile")
        if not isinstance(slug, str) or not slug:
            raise HelperError("'profile' must be a profile slug")

        self._catalog = ProfileCatalog.load(self.settings.profile_dirs)
        profile = self._catalog.get(slug)

        firefox = self.settings.firefox_path
        if firefox is None or not firefox.is_file():
            raise HelperError(
                "Firefox was not found; set PRIVACYFOX_FIREFOX or install firefox"
            )

        req_verify = payload.get("require_verification")
        require_verification = (
            bool(req_verify)
            if isinstance(req_verify, bool)
            else self.settings.require_verification
        )
        fp_persona = payload.get("fingerprint_persona")
        fingerprint_persona = fp_persona if isinstance(fp_persona, str) and fp_persona else "random"

        verifier_xpi: Path | None = None
        if self.settings.verifier_xpi.is_file():
            verifier_xpi = self.settings.verifier_xpi
        elif require_verification:
            raise HelperError(
                f"verification is required but {self.settings.verifier_xpi} is missing"
            )

        environment = _validate_environment(payload.get("environment"))
        request = SessionRequest(
            profile=profile,
            uid=self._uid,
            gid=self._gid,
            host_home=self._home,
            host_environment=environment,
            firefox=firefox,
            runtime_dir=self.settings.runtime_dir,
            verifier_xpi=verifier_xpi,
            verifier_sha256=_sidecar_sha256(verifier_xpi),
            native_host_path=self.settings.native_host_path,
            require_verification=require_verification,
            require_signature=True,
            mount_profile=True,
            fingerprint_persona=fingerprint_persona,
            sandbox=self.settings.sandbox,
        )
        session = Session(request, on_status=self._emit_status, runner=self.runner)
        self._session = session
        self._session_thread = threading.Thread(
            target=self._run_start,
            args=(session,),
            name="pf-start",
            daemon=True,
        )
        self._session_thread.start()
        self._write(ok_response(request_id, {"accepted": True, "profile": profile.slug}))

    def _run_start(self, session: Session) -> None:
        try:
            session.start()
        except Exception as exc:
            _LOG.warning("session start failed: %s", exc)
            self._emit_log(f"start failed: {exc}", "error")
        finally:
            if session.cancel_requested:
                try:
                    session.stop()
                except Exception as exc:  # pragma: no cover - defensive
                    _LOG.error("cancelled session stop failed: %s", exc)

    def _handle_stop(self, request_id: int, _payload: dict[str, Any]) -> None:
        session = self._session
        if session is None:
            self._write(ok_response(request_id, status_payload(_idle_snapshot())))
            return
        if self._session_thread is not None and self._session_thread.is_alive():
            session.request_stop()
            self._write(ok_response(request_id, {"accepted": True, "stopping": True}))
            return
        snapshot = session.stop()
        self._write(ok_response(request_id, status_payload(snapshot)))

    def _handle_leak_test(self, request_id: int, _payload: dict[str, Any]) -> None:
        session = self._session
        if session is None or session.state is not SessionState.PROTECTED:
            raise HelperError("the session is not protected")
        if self._leak_thread is not None and self._leak_thread.is_alive():
            raise HelperError("a leak test is already running")
        self._leak_thread = threading.Thread(
            target=self._run_leak_test,
            args=(session,),
            name="pf-leak",
            daemon=True,
        )
        self._leak_thread.start()
        self._write(ok_response(request_id, {"accepted": True}))

    def _run_leak_test(self, session: Session) -> None:
        try:
            result = session.leak_test()
        except Exception as exc:  # pragma: no cover - defensive
            result = VerificationResult.unverified(f"leak test failed: {exc}")
        self._write(verification_event(result))

    def _handle_logs(self, request_id: int, _payload: dict[str, Any]) -> None:
        entries = [
            {
                "timestamp": entry.timestamp.isoformat(),
                "level": entry.level,
                "message": entry.message,
            }
            for entry in pf_logging.snapshot()[-200:]
        ]
        self._write(ok_response(request_id, {"entries": entries}))

    def _handle_shutdown(self, request_id: int, _payload: dict[str, Any]) -> None:
        self._write(ok_response(request_id, {"shutdown": True}))
        self._stop.set()

    # ------------------------------------------------------------------
    # Output
    # ------------------------------------------------------------------

    def _emit_status(self, snapshot: StatusSnapshot) -> None:
        self._write(status_event(snapshot))

    def _emit_log(self, message: str, level: str) -> None:
        self._write(log_event(message, level))

    def _write(self, payload: dict[str, Any]) -> None:
        line = encode(payload)
        try:
            with self._write_lock:
                self.stdout.write(line)
                self.stdout.flush()
        except (BrokenPipeError, OSError, ValueError):
            self._stop.set()


def _resolve_user(uid: int | None) -> tuple[int, int, Path]:
    if pwd is None:
        raise HelperError("the Linux privileged helper is not supported on this platform")
    if uid is None:
        raw = os.environ.get("PKEXEC_UID")
        if raw is not None:
            try:
                uid = int(raw)
            except ValueError as exc:
                raise HelperError(f"invalid PKEXEC_UID: {raw!r}") from exc
        else:
            uid = os.getuid()
    if uid == 0:
        raise HelperError(
            "refusing to run Firefox as root; invoke the helper through pkexec "
            "or pass --uid with the desktop user's id"
        )
    try:
        entry = pwd.getpwuid(uid)
    except KeyError as exc:
        raise HelperError(f"unknown uid: {uid}") from exc
    return uid, entry.pw_gid, Path(entry.pw_dir)


def _validate_environment(raw: object) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise HelperError("'environment' must be an object")
    result: dict[str, str] = {}
    for key, value in raw.items():
        if key not in _ENV_ALLOWLIST:
            continue
        if not isinstance(value, str) or not value or len(value) > 4096:
            raise HelperError(f"invalid value for {key}")
        if any(character in value for character in ("\x00", "\n", "\r")):
            raise HelperError(f"invalid character in {key}")
        if key in {"XAUTHORITY", "XDG_RUNTIME_DIR"}:
            if not Path(value).is_absolute():
                raise HelperError(f"{key} must be an absolute path")
        elif not _DISPLAY_RE.match(value):
            raise HelperError(f"invalid display value for {key}")
        result[key] = value
    return result


def _sidecar_sha256(path: Path | None) -> str | None:
    if path is None:
        return None
    sidecar = Path(str(path) + ".sha256")
    if not sidecar.is_file():
        return None
    try:
        token = sidecar.read_text(encoding="utf-8").split()[0].lower()
    except (OSError, IndexError) as exc:
        raise HelperError(f"cannot read verifier digest: {exc}") from exc
    if not _SHA256_RE.match(token):
        raise HelperError(f"invalid verifier digest in {sidecar}")
    return token


def _idle_snapshot() -> StatusSnapshot:
    return StatusSnapshot(state=SessionState.IDLE, message="Ready")


def _restore_stale_ip_forward(runtime_dir: Path, runner: SubprocessRunner) -> None:
    state_file = runtime_dir / "ip_forward.previous"
    if not state_file.is_file():
        return
    try:
        value = state_file.read_text(encoding="ascii").strip()
    except OSError:
        value = ""
    if value in {"0", "1"}:
        runner.run(
            ("sysctl", "-q", "-w", f"net.ipv4.ip_forward={value}"), check=False
        )
    with contextlib.suppress(OSError):
        state_file.unlink(missing_ok=True)


def _remove_stale_session_dirs(runtime_dir: Path, runner: SubprocessRunner) -> None:
    try:
        entries = list(runtime_dir.iterdir())
    except OSError:
        return
    for entry in entries:
        if not entry.is_dir() or not _SESSION_DIR_RE.match(entry.name):
            continue
        runner.run(("umount", "-l", str(entry)), check=False)
        shutil.rmtree(entry, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="privacyfox-helper")
    parser.add_argument("--stdio", action="store_true", help="serve the line protocol")
    parser.add_argument("--uid", type=int, default=None, help="desktop user id (pkexec sets PKEXEC_UID)")
    parser.add_argument("--runtime-dir", type=Path, default=None)
    parser.add_argument("--log-level", default=None)
    args = parser.parse_args(argv)

    if fcntl is None or pwd is None:
        print(
            "privacyfox-helper is the Linux privileged helper and is not supported on this platform; "
            "use the Windows service backend on Windows 11.",
            file=sys.stderr,
        )
        return 2

    if os.geteuid() != 0:
        print(
            "privacyfox-helper must run as root; start it through pkexec",
            file=sys.stderr,
        )
        return 2

    pf_logging.install(
        getattr(logging, (args.log_level or "INFO").upper(), logging.INFO)
    )
    settings = Settings.from_environment()
    if args.runtime_dir is not None:
        settings = replace(settings, runtime_dir=args.runtime_dir)

    runtime = settings.runtime_dir
    try:
        runtime.mkdir(parents=True, exist_ok=True)
        # The unprivileged browser user must traverse into per-session
        # directories under the runtime dir.  0711 allows traversal without
        # making the directory world-readable.
        os.chmod(runtime, 0o711)
    except OSError as exc:
        print(f"cannot create runtime directory {runtime}: {exc}", file=sys.stderr)
        return 2

    lock_path = runtime / "helper.lock"
    try:
        lock_file = lock_path.open("w", encoding="ascii")
    except OSError as exc:
        print(f"cannot open helper lock: {exc}", file=sys.stderr)
        return 2
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("another privacyFox helper is already running", file=sys.stderr)
        lock_file.close()
        return 1

    runner = SubprocessRunner()
    try:
        for note in cleanup_stale(runner):
            _LOG.info("%s", note)
        _restore_stale_ip_forward(runtime, runner)
        _remove_stale_session_dirs(runtime, runner)
        server = HelperServer(settings, uid=args.uid)
        server.serve()
    except HelperError as exc:
        print(f"privacyfox-helper: {exc}", file=sys.stderr)
        return 2
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        lock_file.close()
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised as a subprocess
    raise SystemExit(main())
