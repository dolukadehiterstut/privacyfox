"""Qt bridge to the privileged helper.

Helper callbacks arrive on reader threads.  They are re-emitted as Qt signals,
which Qt delivers to the GUI thread through a queued connection.  Long-running
operations (starting ``pkexec``, stopping the session, leak tests) run on short
worker threads so the window never freezes.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
from collections.abc import Mapping
from datetime import UTC, datetime

from PyQt6.QtCore import QObject, pyqtSignal

from privacyfox.config import Settings
from privacyfox.errors import PrivacyFoxError
from privacyfox.helper.client import HelperClient
from privacyfox.models import SessionState, StatusSnapshot, VerificationResult

_LOG = logging.getLogger(__name__)


class HelperBridge(QObject):
    # ``arguments`` is required by PyQt6's type stubs even though it is
    # optional at runtime; an empty sequence keeps the runtime behaviour of
    # positional signal arguments unchanged.
    status_changed = pyqtSignal(object, arguments=())
    verification_ready = pyqtSignal(object, arguments=())
    log_message = pyqtSignal(str, str, arguments=())
    helper_ready = pyqtSignal(arguments=())
    helper_failed = pyqtSignal(str, arguments=())
    helper_exited = pyqtSignal(str, arguments=())
    error = pyqtSignal(str, arguments=())

    def __init__(
        self,
        settings: Settings,
        *,
        use_pkexec: bool = True,
        python_module: bool = False,
    ) -> None:
        super().__init__()
        self.settings = settings
        self._is_windows_preview = sys.platform == "win32"
        self._client = HelperClient(
            settings.helper_path,
            use_pkexec=use_pkexec,
            python_module=python_module,
            on_status=self._on_status,
            on_verification=self._on_verification,
            on_log=self._on_log,
            on_exit=self._on_exit,
        )
        self._state_lock = threading.Lock()
        self._start_lock = threading.Lock()
        self._starting = False
        self._ready = False
        self._closing = False
        self._preview_proc: subprocess.Popen[str] | None = None
        self._preview_profile = None
        self._preview_started_at: datetime | None = None

    # ------------------------------------------------------------------
    # Callbacks from the client's reader thread
    # ------------------------------------------------------------------

    def _on_status(self, snapshot: StatusSnapshot) -> None:
        self.status_changed.emit(snapshot)

    def _on_verification(self, result: VerificationResult) -> None:
        self.verification_ready.emit(result)

    def _on_log(self, message: str, level: str) -> None:
        self.log_message.emit(message, level)

    def _on_exit(self, detail: str) -> None:
        with self._state_lock:
            self._ready = False
        self.helper_exited.emit(detail)

    # ------------------------------------------------------------------
    # Public operations
    # ------------------------------------------------------------------

    @property
    def ready(self) -> bool:
        with self._state_lock:
            return self._ready

    def ensure_started(self) -> None:
        self._spawn(self._ensure_started_sync, "pf-helper-start")

    def _ensure_started_sync(self) -> bool:
        with self._start_lock:
            if self._closing:
                return False
            if self._is_windows_preview:
                with self._state_lock:
                    self._ready = True
                self.helper_ready.emit()
                return True
            if self._client.alive:
                with self._state_lock:
                    self._ready = True
                return True
            with self._state_lock:
                self._starting = True
            try:
                self._client.start()
            except (PrivacyFoxError, OSError) as exc:
                with self._state_lock:
                    self._starting = False
                    self._ready = False
                self.helper_failed.emit(str(exc))
                return False
            except Exception as exc:  # pragma: no cover - unexpected
                with self._state_lock:
                    self._starting = False
                    self._ready = False
                self.helper_failed.emit(f"unexpected error: {exc}")
                return False
            with self._state_lock:
                self._starting = False
                self._ready = True
            self.helper_ready.emit()
            return True

    def start_session(
        self,
        profile: str,
        environment: Mapping[str, str],
        *,
        require_verification: bool | None = None,
        fingerprint_persona: str | None = None,
    ) -> None:
        def worker() -> None:
            if not self._ensure_started_sync():
                return
            try:
                if self._is_windows_preview:
                    self._start_windows_preview(profile)
                else:
                    self._client.start_session(
                        profile,
                        environment,
                        require_verification=require_verification,
                        fingerprint_persona=fingerprint_persona,
                    )
            except (PrivacyFoxError, OSError) as exc:
                self.error.emit(str(exc))
            except Exception as exc:  # pragma: no cover - unexpected
                self.error.emit(f"unexpected error: {exc}")

        self._spawn(worker, "pf-start-session")

    def stop_session(self) -> None:
        def worker() -> None:
            try:
                if self._is_windows_preview:
                    self._stop_windows_preview()
                    return
                if not self._client.alive:
                    return
                self._client.stop_session()
            except (PrivacyFoxError, OSError) as exc:
                self.error.emit(str(exc))

        self._spawn(worker, "pf-stop-session")

    def leak_test(self) -> None:
        def worker() -> None:
            if not self._client.alive:
                return
            try:
                self._client.leak_test()
            except (PrivacyFoxError, OSError) as exc:
                self.error.emit(str(exc))

        self._spawn(worker, "pf-leak-test")

    def request_status(self) -> None:
        if not self.ready:
            return

        def worker() -> None:
            try:
                if self._is_windows_preview:
                    snap = self._windows_preview_status()
                    if snap is not None:
                        self.status_changed.emit(snap)
                    return
                snapshot = self._client.status()
            except (PrivacyFoxError, OSError):
                return
            self.status_changed.emit(snapshot)

        self._spawn(worker, "pf-status")

    def shutdown(self) -> None:
        with self._state_lock:
            if self._closing:
                return
            self._closing = True
            was_ready = self._ready
            self._ready = False
        if self._is_windows_preview:
            try:
                self._stop_windows_preview()
            except Exception:
                pass
            return
        if was_ready:
            try:
                self._client.close()
            except Exception:  # pragma: no cover - best effort on exit
                _LOG.debug("helper close failed", exc_info=True)

    # ------------------------------------------------------------------
    # Windows preview (no WFP enforcement)
    # ------------------------------------------------------------------

    def _windows_preview_status(self) -> StatusSnapshot | None:
        proc = self._preview_proc
        profile = self._preview_profile
        if proc is None:
            return StatusSnapshot(state=SessionState.IDLE, message="Ready (Windows preview mode; no network enforcement)")
        code = proc.poll()
        if code is None:
            return StatusSnapshot(
                state=SessionState.CONNECTING,
                message="Windows preview running (NO WFP kill switch / DNS / IPv6 enforcement). Not protected.",
                profile_slug=getattr(profile, "slug", None),
                profile_name=getattr(profile, "name", None),
                started_at=self._preview_started_at,
            )
        return StatusSnapshot(state=SessionState.IDLE, message="Preview session closed")

    def _start_windows_preview(self, profile_slug: str) -> None:
        from privacyfox.config import ProfileCatalog, resolve_profile
        from privacyfox.core.profile import SessionProfile, select_persona
        from privacyfox.models import SessionPaths
        from privacyfox.util import find_firefox, new_session_id

        if self._preview_proc is not None and self._preview_proc.poll() is None:
            raise PrivacyFoxError("A preview session is already running")

        self.status_changed.emit(StatusSnapshot(state=SessionState.PREPARING, message="Preparing Windows preview session (no network enforcement)..."))
        self.log_message.emit("Windows preview mode: no WFP kill switch/DNS/IPv6 enforcement is active.", "warning")

        catalog = ProfileCatalog.load(self.settings.profile_dirs)
        profile = catalog.get(profile_slug)
        firefox = self.settings.firefox_path or find_firefox()
        if firefox is None:
            raise PrivacyFoxError("Firefox was not found. Install Mozilla Firefox or set PRIVACYFOX_FIREFOX to firefox.exe.")

        session_id = new_session_id()
        paths = SessionPaths.from_root(self.settings.runtime_dir / session_id)
        persona = select_persona("random")

        def _resolve_host(host: str) -> list[str]:
            import socket
            infos = socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
            return [str(info[4][0]) for info in infos]

        resolved = resolve_profile(profile, _resolve_host)
        session = SessionProfile(
            paths=paths,
            profile=resolved,
            runner=_NoopRunner(),
            uid=0,
            gid=0,
            verifier_xpi=self.settings.verifier_xpi if self.settings.verifier_xpi.exists() else None,
            verifier_sha256=None,
            require_verifier=False,
            require_signature=False,
            native_host_path=self.settings.native_host_path,
            fingerprint_persona="random",
            persona=persona,
        )
        session.prepare(mount=False)
        self._write_windows_homepage(paths)

        env = os.environ.copy()
        env.update({
            "HOME": str(paths.home),
            "XDG_CACHE_HOME": str(paths.cache),
            "XDG_CONFIG_HOME": str(paths.home / ".config"),
            "XDG_DATA_HOME": str(paths.home / ".local" / "share"),
            "TMPDIR": str(paths.tmp),
            "MOZ_CRASHREPORTER_DISABLE": "1",
        })
        args = [
            str(firefox),
            "--profile",
            str(paths.profile),
            "--no-remote",
            "--new-instance",
            (paths.profile / "homepage.html").as_uri(),
        ]
        proc = subprocess.Popen(args, env=env)
        self._preview_proc = proc
        self._preview_profile = resolved
        self._preview_started_at = datetime.now(UTC)
        self._preview_session = session
        self.status_changed.emit(
            StatusSnapshot(
                state=SessionState.CONNECTING,
                message="Windows preview running (NO WFP kill switch / DNS / IPv6 enforcement). Not protected.",
                profile_slug=resolved.slug,
                profile_name=resolved.name,
                started_at=self._preview_started_at,
            )
        )
        self._spawn(lambda: self._monitor_windows_preview(proc, session), "pf-win-preview-monitor")

    def _write_windows_homepage(self, paths) -> None:
        try:
            page = paths.profile / "homepage.html"
            if not page.exists():
                return
            html = page.read_text(encoding="utf-8", errors="replace")
            banner = (
                "<div style='margin:16px;padding:12px 14px;border:1px solid #f59e0b;"
                "background:#3a2a00;color:#fde68a;font:14px sans-serif;border-radius:8px'>"
                "<strong>Windows preview mode:</strong> no WFP kill-switch, DNS, or IPv6 enforcement is active. "
                "This session is NOT protected like the Linux backend.</div>"
            )
            if "<body>" in html:
                page.write_text(html.replace("<body>", "<body>" + banner, 1), encoding="utf-8")
        except Exception:
            pass

    def _monitor_windows_preview(self, proc, session) -> None:
        proc.wait()
        with self._state_lock:
            if self._preview_proc is proc:
                self._preview_proc = None
        try:
            session.cleanup()
        except Exception as exc:
            self.log_message.emit(f"Cleanup warning: {exc}", "warning")
        self.status_changed.emit(StatusSnapshot(state=SessionState.IDLE, message="Windows preview session closed"))

    def _stop_windows_preview(self) -> None:
        proc = self._preview_proc
        if proc is None:
            self.status_changed.emit(StatusSnapshot(state=SessionState.IDLE, message="Ready"))
            return
        self.status_changed.emit(StatusSnapshot(state=SessionState.STOPPING, message="Stopping Windows preview session..."))
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        # monitor thread will emit IDLE and cleanup

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _spawn(self, target: object, name: str) -> None:
        thread = threading.Thread(target=target, name=name, daemon=True)  # type: ignore[arg-type]
        thread.start()


class _NoopRunner:
    def run(self, argv, *, check=True, input_text=None, timeout=None):
        raise PrivacyFoxError(f"command execution is not available in Windows preview mode: {argv}")
