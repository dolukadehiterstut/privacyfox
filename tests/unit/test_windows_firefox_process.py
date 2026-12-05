from __future__ import annotations

import sys
from pathlib import Path

from privacyfox.platforms.windows.firefox_process import (
    firefox_launch_args,
    wait_for_firefox_exit,
)


def test_firefox_launch_args_keep_launcher_alive(tmp_path: Path) -> None:
    args = firefox_launch_args("firefox.exe", tmp_path, "file:///homepage.html")

    assert args[0] == "firefox.exe"
    assert "-wait-for-browser" in args
    assert "--new-instance" in args
    assert "--no-remote" in args
    assert args[-1] == "file:///homepage.html"
    # The profile path must be a distinct argument, not part of --profile=.
    profile_index = args.index("--profile")
    assert args[profile_index + 1] == str(tmp_path)


def test_wait_for_firefox_exit_returns_launcher_code(monkeypatch) -> None:
    class FakeProc:
        def wait(self) -> int:
            return 7

    if sys.platform == "win32":
        monkeypatch.setattr(
            "privacyfox.platforms.windows.firefox_process._firefox_using_profile",
            lambda _profile: False,
        )

    assert wait_for_firefox_exit(FakeProc(), "profile") == 7


def test_wait_for_firefox_exit_does_not_fail_on_inspection_error(monkeypatch) -> None:
    class FakeProc:
        def wait(self) -> int:
            return 0

    if sys.platform == "win32":
        def boom(_profile):
            raise OSError("process inspection failed")

        monkeypatch.setattr(
            "privacyfox.platforms.windows.firefox_process._firefox_using_profile",
            boom,
        )

    assert wait_for_firefox_exit(FakeProc(), "profile") == 0
