from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path

from privacyfox.config import Settings, resolve_profile
from privacyfox.core.profile import SessionProfile, select_persona
from privacyfox.errors import ConfigError, ProfileError
from privacyfox.models import ExtensionProfile, SessionPaths
from privacyfox.util import find_firefox, new_session_id

_LOG = logging.getLogger(__name__)


def _default_windows_runtime() -> Path:
    local = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    return local / "privacyfox" / "runtime"


def run_windows_preview(settings: Settings, profile: ExtensionProfile) -> int:
    """Run a local Windows preview session.

    IMPORTANT: This mode is NOT the Windows security model. It does not enforce
    WFP kill-switch, DNS blocking, or IPv6 blocking. It only launches a
    dedicated Firefox profile with privacyFox's profile/prefs/extensions for
    development/testing on Windows.
    """

    firefox = settings.firefox_path or find_firefox()
    if firefox is None:
        raise ProfileError(
            "Firefox was not found. Install Mozilla Firefox or set PRIVACYFOX_FIREFOX to firefox.exe."
        )

    print(
        "WARNING: Windows preview mode only. No WFP kill switch / DNS / IPv6 enforcement is active. "
        "Do not treat this as protected browsing.",
        flush=True,
    )

    session_id = new_session_id()
    runtime_dir = settings.runtime_dir or _default_windows_runtime()
    paths = SessionPaths.from_root(runtime_dir / session_id)
    persona = select_persona("random")
    resolved = resolve_profile(profile, _resolve_host_windows)

    session = SessionProfile(
        paths=paths,
        profile=resolved,
        runner=_NoopRunner(),
        uid=0,
        gid=0,
        verifier_xpi=settings.verifier_xpi if settings.verifier_xpi.exists() else None,
        verifier_sha256=None,
        require_verifier=False,
        require_signature=False,
        native_host_path=settings.native_host_path,
        fingerprint_persona="random",
        persona=persona,
    )

    # No Linux tmpfs mount on Windows.
    session.prepare(mount=False)
    _write_windows_homepage(paths, resolved)

    env = os.environ.copy()
    env.update(
        {
            "HOME": str(paths.home),
            "XDG_CACHE_HOME": str(paths.cache),
            "XDG_CONFIG_HOME": str(paths.home / ".config"),
            "XDG_DATA_HOME": str(paths.home / ".local" / "share"),
            "TMPDIR": str(paths.tmp),
            "MOZ_CRASHREPORTER_DISABLE": "1",
            "MOZ_ENABLE_WAYLAND": "0",
        }
    )

    args = [
        str(firefox),
        "--profile",
        str(paths.profile),
        "--no-remote",
        "--new-instance",
        (paths.profile / "homepage.html").as_uri(),
    ]
    print(f"Starting Firefox profile (NOT network-enforced): {paths.profile}", flush=True)
    proc = subprocess.Popen(args, env=env)
    try:
        return proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        return 130
    finally:
        try:
            session.cleanup()
        except Exception as exc:
            _LOG.warning("cleanup failed: %s", exc)


def _write_windows_homepage(paths: SessionPaths, profile: ExtensionProfile) -> None:
    # Reuse existing homepage but add clear warning banner.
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
            html = html.replace("<body>", "<body>" + banner, 1)
            page.write_text(html, encoding="utf-8")
    except Exception:
        pass


def _resolve_host_windows(host: str) -> list[str]:
    import socket

    try:
        infos = socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ProfileError(f"cannot resolve {host!r}: {exc}") from exc
    return [str(info[4][0]) for info in infos]


class _NoopRunner:
    def run(self, argv, *, check=True, input_text=None, timeout=None):
        # Should not be used on Windows preview path (mount=False, no network manager).
        raise ConfigError(f"command execution is not available in Windows preview mode: {argv}")
