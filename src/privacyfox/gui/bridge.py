"""Qt bridge to the privileged helper.

Helper callbacks arrive on reader threads.  They are re-emitted as Qt signals,
which Qt delivers to the GUI thread through a queued connection.  Long-running
operations (starting ``pkexec``, stopping the session, leak tests) run on short
worker threads so the window never freezes.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Mapping

from PyQt6.QtCore import QObject, pyqtSignal

from privacyfox.config import Settings
from privacyfox.errors import PrivacyFoxError
from privacyfox.helper.client import HelperClient
from privacyfox.models import StatusSnapshot, VerificationResult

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
            if not self._client.alive:
                return
            try:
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
        if was_ready:
            try:
                self._client.close()
            except Exception:  # pragma: no cover - best effort on exit
                _LOG.debug("helper close failed", exc_info=True)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _spawn(self, target: object, name: str) -> None:
        thread = threading.Thread(target=target, name=name, daemon=True)  # type: ignore[arg-type]
        thread.start()
