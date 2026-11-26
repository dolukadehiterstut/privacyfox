"""Unprivileged client for the helper's line protocol.

The client owns the ``pkexec`` child process and two reader threads.  All
callbacks are invoked from the stdout reader thread; a Qt caller must bridge
them to the GUI thread (for example with a signal).
"""

from __future__ import annotations

import contextlib
import logging
import os
import subprocess
import sys
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from privacyfox.errors import DependencyError, HelperError
from privacyfox.helper.protocol import (
    decode,
    encode,
    status_from_payload,
    verification_from_payload,
)
from privacyfox.models import StatusSnapshot, VerificationResult

_LOG = logging.getLogger(__name__)

StatusHandler = Callable[[StatusSnapshot], None]
VerificationHandler = Callable[[VerificationResult], None]
LogHandler = Callable[[str, str], None]
ExitHandler = Callable[[str], None]


@dataclass
class _Pending:
    event: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: str | None = None


def _as_dict(payload: Any, command: str) -> dict[str, Any]:
    """Validate a response that is expected to be a JSON object."""

    if not isinstance(payload, dict):
        raise HelperError(f"unexpected response to {command!r}: expected an object")
    return dict(payload)


class HelperClient:
    def __init__(
        self,
        helper_path: Path,
        *,
        use_pkexec: bool = True,
        python_module: bool = False,
        on_status: StatusHandler | None = None,
        on_verification: VerificationHandler | None = None,
        on_log: LogHandler | None = None,
        on_exit: ExitHandler | None = None,
    ) -> None:
        self.helper_path = helper_path
        self.use_pkexec = use_pkexec
        self.python_module = python_module
        self.on_status = on_status
        self.on_verification = on_verification
        self.on_log = on_log
        self.on_exit = on_exit

        self._process: subprocess.Popen[str] | None = None
        self._stdin: Any = None
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, _Pending] = {}
        self._id_lock = threading.Lock()
        self._next_id = 0
        self._stderr_lines: list[str] = []
        self._closed = threading.Event()
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------------
    # Process
    # ------------------------------------------------------------------

    def start(self, *, timeout: float = 10.0) -> None:
        if self._process is not None and self._process.poll() is None:
            return
        argv = self._argv()
        try:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                close_fds=True,
            )
        except FileNotFoundError as exc:
            raise DependencyError(f"cannot start helper: {exc}") from exc
        except OSError as exc:
            raise HelperError(f"cannot start helper: {exc}") from exc

        self._process = process
        self._stdin = process.stdin
        self._closed.clear()
        self._stderr_lines.clear()

        for target, name in (
            (self._read_stdout, "pf-client-out"),
            (self._read_stderr, "pf-client-err"),
        ):
            thread = threading.Thread(target=target, name=name, daemon=True)
            thread.start()
            self._threads.append(thread)

        try:
            self.request("ping", timeout=timeout)
        except HelperError as exc:
            detail = self.stderr_text()
            self.close(force=True)
            raise HelperError(
                f"helper did not become ready: {exc}"
                + (f" ({detail})" if detail else "")
            ) from exc

    def _argv(self) -> list[str]:
        if self.python_module:
            command = [
                sys.executable,
                "-m",
                "privacyfox.helper.daemon",
                "--stdio",
            ]
        else:
            command = [str(self.helper_path), "--stdio"]
        if self.use_pkexec:
            return ["pkexec", *command]
        # Development mode: this process must already be root (for example
        # through sudo).  Tell the helper which desktop user to drop to.
        target = os.environ.get("SUDO_UID") or os.environ.get("PKEXEC_UID")
        if target is None:
            target = str(os.getuid())
        return [*command, "--uid", target]

    def close(self, *, force: bool = False) -> None:
        process = self._process
        if process is None:
            return
        if not force and process.poll() is None:
            with contextlib.suppress(HelperError):
                self.request("shutdown", timeout=3.0)
        try:
            if self._stdin is not None:
                self._stdin.close()
        except OSError:
            pass
        try:
            process.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3.0)
        self._closed.set()
        self._fail_pending("helper closed")
        self._process = None
        self._stdin = None

    def __enter__(self) -> HelperClient:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def alive(self) -> bool:
        return (
            self._process is not None
            and self._process.poll() is None
            and not self._closed.is_set()
        )

    def stderr_text(self) -> str:
        return "\n".join(self._stderr_lines[-8:]).strip()

    # ------------------------------------------------------------------
    # Requests
    # ------------------------------------------------------------------

    def request(
        self,
        command: str,
        payload: Mapping[str, Any] | None = None,
        *,
        timeout: float = 30.0,
    ) -> Any:
        if self._stdin is None or self._process is None:
            raise HelperError("helper is not running")
        if self._process.poll() is not None:
            raise HelperError(
                "helper exited" + (f": {self.stderr_text()}" if self.stderr_text() else "")
            )
        with self._id_lock:
            self._next_id += 1
            request_id = self._next_id
        pending = _Pending()
        with self._pending_lock:
            self._pending[request_id] = pending

        message: dict[str, Any] = {"id": request_id, "command": command}
        if payload:
            message.update(payload)
        try:
            with self._write_lock:
                self._stdin.write(encode(message))
                self._stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            with self._pending_lock:
                self._pending.pop(request_id, None)
            raise HelperError(f"cannot write to helper: {exc}") from exc

        if not pending.event.wait(timeout):
            with self._pending_lock:
                self._pending.pop(request_id, None)
            raise HelperError(f"helper did not answer {command!r} in time")
        if pending.error:
            raise HelperError(pending.error)
        return pending.result

    def ping(self) -> dict[str, Any]:
        return _as_dict(self.request("ping"), "ping")

    def start_session(
        self,
        profile: str,
        environment: Mapping[str, str],
        *,
        require_verification: bool | None = None,
        fingerprint_persona: str | None = None,
    ) -> dict[str, Any]:
        data: dict[str, Any] = {"profile": profile, "environment": dict(environment)}
        if require_verification is not None:
            data["require_verification"] = require_verification
        if fingerprint_persona is not None:
            data["fingerprint_persona"] = fingerprint_persona
        payload = self.request("start", data, timeout=15.0)
        return _as_dict(payload, "start")

    def stop_session(self) -> dict[str, Any]:
        return _as_dict(self.request("stop", timeout=60.0), "stop")

    def status(self) -> StatusSnapshot:
        payload = self.request("status")
        return status_from_payload(payload)

    def leak_test(self) -> dict[str, Any]:
        return _as_dict(self.request("leak_test", timeout=15.0), "leak_test")

    def logs(self) -> list[dict[str, Any]]:
        payload = self.request("logs")
        entries = payload.get("entries", []) if isinstance(payload, dict) else []
        return [entry for entry in entries if isinstance(entry, dict)]

    def shutdown(self) -> None:
        self.request("shutdown", timeout=3.0)

    # ------------------------------------------------------------------
    # Reader threads
    # ------------------------------------------------------------------

    def _read_stdout(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            return
        try:
            for line in process.stdout:
                if not line.strip():
                    continue
                try:
                    payload = decode(line)
                except HelperError as exc:
                    _LOG.warning("bad helper output: %s", exc)
                    continue
                self._dispatch(payload)
        finally:
            self._closed.set()
            self._fail_pending("helper exited")
            process.wait()
            detail = self.stderr_text()
            if self.on_exit is not None:
                try:
                    self.on_exit(detail or f"helper exited with status {process.returncode}")
                except Exception:  # pragma: no cover - callback boundary
                    _LOG.debug("exit callback failed", exc_info=True)

    def _read_stderr(self) -> None:
        process = self._process
        if process is None or process.stderr is None:
            return
        for line in process.stderr:
            text = line.rstrip()
            if text:
                self._stderr_lines.append(text)
                if len(self._stderr_lines) > 50:
                    self._stderr_lines.pop(0)

    def _dispatch(self, payload: dict[str, Any]) -> None:
        if "event" in payload:
            event = payload.get("event")
            if event == "status" and self.on_status is not None:
                raw = payload.get("status")
                if isinstance(raw, Mapping):
                    self._safe(self.on_status, status_from_payload(raw))
            elif event == "verification" and self.on_verification is not None:
                raw = payload.get("verification")
                if isinstance(raw, Mapping):
                    self._safe(self.on_verification, verification_from_payload(raw))
            elif event == "log" and self.on_log is not None:
                message = payload.get("message")
                level = payload.get("level", "info")
                if isinstance(message, str):
                    self._safe(self.on_log, message, str(level))
            return

        request_id = payload.get("id")
        if not isinstance(request_id, int):
            return
        with self._pending_lock:
            pending = self._pending.pop(request_id, None)
        if pending is None:
            return
        if payload.get("ok"):
            pending.result = payload.get("result")
        else:
            pending.error = str(payload.get("error", "helper error"))
        pending.event.set()

    def _fail_pending(self, message: str) -> None:
        with self._pending_lock:
            pending = list(self._pending.values())
            self._pending.clear()
        for item in pending:
            item.error = message
            item.event.set()

    @staticmethod
    def _safe(callback: Callable[..., None], *args: Any) -> None:
        try:
            callback(*args)
        except Exception:  # pragma: no cover - callback boundary
            _LOG.debug("client callback failed", exc_info=True)


def display_environment(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Collect the small set of variables the helper accepts from the GUI."""

    source = os.environ if environ is None else environ
    keys = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR")
    return {key: source[key] for key in keys if source.get(key)}
