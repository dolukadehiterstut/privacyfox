from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from helpers import FakeRunner, make_profile
from privacyfox.core import session as session_mod
from privacyfox.core.session import Session, SessionRequest
from privacyfox.models import SessionState, VerificationResult


def build_session(tmp_path: Path) -> Session:
    request = SessionRequest(
        profile=make_profile(tmp_path),
        uid=1000,
        gid=1000,
        host_home=tmp_path / "home",
        host_environment={"DISPLAY": ":0"},
        firefox=Path("/usr/bin/firefox"),
        runtime_dir=tmp_path / "run",
        require_verification=False,
    )
    return Session(request, runner=FakeRunner())


class FakeProcess:
    def __init__(self, code: int = 0) -> None:
        self.code = code
        self.waited = False

    def wait(self, timeout: float | None = None) -> int:
        self.waited = True
        return self.code


class FakeLauncher:
    def __init__(self, code: int = 0) -> None:
        self._process: FakeProcess | None = FakeProcess(code)
        self.stopped = False

    @property
    def process(self) -> FakeProcess | None:
        return self._process

    def stop(self) -> None:
        self.stopped = True
        self._process = None


def test_monitor_tears_down_when_firefox_exits(tmp_path: Path) -> None:
    session = build_session(tmp_path)
    launcher = FakeLauncher()
    session._state = SessionState.PROTECTED
    session._launcher = launcher  # type: ignore[assignment]
    session._finished.clear()
    process = launcher.process

    session._monitor()

    assert process is not None and process.waited
    assert launcher.stopped
    assert session._finished.is_set()
    assert session.state is SessionState.IDLE
    assert "Firefox exited" in session._message


def test_monitor_does_nothing_after_explicit_stop(tmp_path: Path) -> None:
    session = build_session(tmp_path)
    launcher = FakeLauncher()
    session._state = SessionState.PROTECTED
    session._launcher = launcher  # type: ignore[assignment]
    session._finished.set()

    session._monitor()

    assert not launcher.stopped
    assert session.state is SessionState.PROTECTED


def test_monitor_does_not_override_error_state(tmp_path: Path) -> None:
    session = build_session(tmp_path)
    launcher = FakeLauncher()
    session._state = SessionState.ERROR
    session._launcher = launcher  # type: ignore[assignment]
    session._finished.clear()

    session._monitor()

    # The browser already exited during a failed leak test; the helper must
    # keep the ERROR state so the GUI reports a leak instead of a clean stop.
    assert not launcher.stopped
    assert session.state is SessionState.ERROR


def test_leak_test_failure_marks_session_finished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = build_session(tmp_path)
    session.request = replace(session.request, require_verification=True)
    session._state = SessionState.PROTECTED
    session._paths = SimpleNamespace(runtime=tmp_path / "run")  # type: ignore[assignment]
    monkeypatch.setattr(session_mod, "fetch_real_ip", lambda: "198.51.100.9")
    monkeypatch.setattr(
        session_mod,
        "wait_for_result",
        lambda *_args, **_kwargs: VerificationResult.unverified("different ip"),
    )

    result = session.leak_test()

    assert result.tunneled is False
    assert session._finished.is_set()
    assert session.state is SessionState.ERROR


def test_leak_test_requires_protected_state(tmp_path: Path) -> None:
    session = build_session(tmp_path)
    result = session.leak_test()
    assert result.tunneled is False
    assert "not protected" in result.detail
