"""Real bubblewrap integration test.

This creates user and PID namespaces, so it is skipped by default.  Run it
with::

    PRIVACYFOX_BWRAP_INTEGRATION=1 pytest -m privileged tests/integration/test_bwrap_real.py -v
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from privacyfox.browsers import bwrap

pytestmark = [pytest.mark.privileged, pytest.mark.integration]


def _require_bwrap() -> str:
    if os.environ.get("PRIVACYFOX_BWRAP_INTEGRATION") != "1":
        pytest.skip("set PRIVACYFOX_BWRAP_INTEGRATION=1 to run the bwrap test")
    binary = shutil.which("bwrap")
    if binary is None:
        pytest.skip("bubblewrap is not installed")
    return binary


def test_real_home_is_unreadable_and_profile_is_writable(tmp_path: Path) -> None:
    binary = _require_bwrap()

    home = tmp_path / "home" / "alice"
    home.mkdir(parents=True)
    secret = home / "secret.txt"
    secret.write_text("SECRET_FROM_REAL_HOME\n", encoding="utf-8")

    session = tmp_path / "run" / "privacyfox" / "1234abcd"
    profile = session / "profile"
    profile.mkdir(parents=True)
    marker = profile / "marker.txt"
    marker.write_text("PROFILE_OK\n", encoding="utf-8")
    probe = profile / "probe.txt"

    script = (
        f"if [ -r {secret} ]; then echo HOME_READABLE; exit 10; fi; "
        f"touch {probe}; cat {marker}"
    )
    argv = bwrap.build_bwrap_argv(
        bwrap=binary,
        host_home=home,
        profile=profile,
        session_root=session,
        environment={},
        command=("/bin/sh", "-c", script),
    )
    result = subprocess.run(argv, capture_output=True, text=True, check=False)

    assert result.returncode == 0, result.stderr
    assert "HOME_READABLE" not in result.stdout
    assert result.stdout.strip() == "PROFILE_OK"
    assert probe.is_file()
