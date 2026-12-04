from __future__ import annotations

import json
import os
import random
from pathlib import Path

import pytest

from helpers import FakeRunner, fail, make_profile, make_xpi
from privacyfox.core.profile import (
    FINGERPRINT_PERSONAS,
    SessionProfile,
    persona_preferences,
    select_persona,
)
from privacyfox.errors import ConfigError, ExtensionError, ProfileError
from privacyfox.models import SessionPaths


def _paths(root: Path) -> SessionPaths:
    return SessionPaths.from_root(root)


def test_prepare_writes_ephemeral_profile(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    paths = _paths(tmp_path / "session")
    runner = FakeRunner()
    session = SessionProfile(
        paths=paths,
        profile=profile,
        runner=runner,
        uid=getattr(os, 'getuid', lambda: 1000)(),
        gid=getattr(os, 'getgid', lambda: 1000)(),
        require_verifier=False,
    )
    session.prepare(mount=False)

    assert paths.profile.is_dir()
    assert paths.home.is_dir()
    assert paths.cache.is_dir()
    assert paths.runtime.is_dir()
    assert paths.tmp.is_dir()
    assert paths.logs.is_dir()
    assert paths.hosts.is_file()
    assert paths.resolv_conf.is_file()
    assert (paths.root / "xpi" / "vpn.xpi").is_file()

    user_js = (paths.profile / "user.js").read_text()
    assert "privacy.resistFingerprinting" in user_js
    policies = json.loads((paths.policies / "policies.json").read_text())["policies"]
    assert policies["ExtensionSettings"]["*"]["installation_mode"] == "blocked"
    assert "203.0.113.10 proxy.example.invalid" in paths.hosts.read_text()
    session.cleanup()
    assert not paths.root.exists()


def test_prepare_installs_verifier_and_native_manifest(tmp_path: Path) -> None:
    verifier = make_xpi(
        tmp_path / "verifier.xpi", addon_id="verifier@privacyfox.io.github"
    )
    profile = make_profile(tmp_path)
    paths = _paths(tmp_path / "session")
    runner = FakeRunner()
    native_host = tmp_path / "privacyfox-verifier-host"
    native_host.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    native_host.chmod(0o755)
    session = SessionProfile(
        paths=paths,
        profile=profile,
        runner=runner,
        uid=getattr(os, 'getuid', lambda: 1000)(),
        gid=getattr(os, 'getgid', lambda: 1000)(),
        verifier_xpi=verifier,
        verifier_sha256=None,
        require_verifier=True,
        require_signature=False,
        native_host_path=native_host,
    )
    session.prepare(mount=False)

    assert (paths.root / "xpi" / "verifier.xpi").is_file()
    manifest = paths.home / ".mozilla" / "native-messaging-hosts" / "io.github.privacyfox.verifier.json"
    assert manifest.is_file()
    payload = json.loads(manifest.read_text())
    assert payload["name"] == "io.github.privacyfox.verifier"
    assert payload["type"] == "stdio"
    assert "verifier@privacyfox.io.github" in payload["allowed_extensions"]


def test_prepare_requires_verifier_when_configured(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    paths = _paths(tmp_path / "session")
    session = SessionProfile(
        paths=paths,
        profile=profile,
        runner=FakeRunner(),
        uid=getattr(os, 'getuid', lambda: 1000)(),
        gid=getattr(os, 'getgid', lambda: 1000)(),
        require_verifier=True,
        verifier_xpi=None,
    )
    with pytest.raises(ExtensionError, match="verifier"):
        session.prepare(mount=False)


def test_prepare_fails_when_native_host_missing(tmp_path: Path) -> None:
    verifier = make_xpi(
        tmp_path / "verifier.xpi", addon_id="verifier@privacyfox.io.github"
    )
    profile = make_profile(tmp_path)
    paths = _paths(tmp_path / "session")
    session = SessionProfile(
        paths=paths,
        profile=profile,
        runner=FakeRunner(),
        uid=getattr(os, 'getuid', lambda: 1000)(),
        gid=getattr(os, 'getgid', lambda: 1000)(),
        verifier_xpi=verifier,
        require_verifier=True,
        require_signature=False,
        native_host_path=tmp_path / "missing-host",
    )
    with pytest.raises(ProfileError, match="native host"):
        session.prepare(mount=False)


def test_cleanup_removes_session(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    paths = _paths(tmp_path / "session")
    session = SessionProfile(
        paths=paths,
        profile=profile,
        runner=FakeRunner(),
        uid=getattr(os, 'getuid', lambda: 1000)(),
        gid=getattr(os, 'getgid', lambda: 1000)(),
        require_verifier=False,
    )
    session.prepare(mount=False)
    assert paths.root.exists()
    session.cleanup()
    assert not paths.root.exists()


def test_mount_failure_raises(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    paths = _paths(tmp_path / "session")
    runner = FakeRunner(
        responses={
            ("mount", "-t", "tmpfs", "-o", "noswap,nodev,nosuid,noexec,size=512m,mode=0700", "tmpfs", str(paths.root)): fail("no noswap"),
        }
    )
    session = SessionProfile(
        paths=paths,
        profile=profile,
        runner=runner,
        uid=getattr(os, 'getuid', lambda: 1000)(),
        gid=getattr(os, 'getgid', lambda: 1000)(),
        require_verifier=False,
    )
    with pytest.raises(ProfileError, match=r"cannot mount session tmpfs|noswap"):
        session.prepare(mount=True)


def test_persona_has_coherent_signals() -> None:
    windows = select_persona("firefox-windows")
    macos = select_persona("firefox-macos")
    assert windows.key == "firefox-windows"
    assert "Windows NT 10.0" in windows.ua
    assert windows.platform == "Win32"
    assert windows.timezone == "America/New_York"
    assert windows.locale == "en-US"
    assert "en-US" in windows.languages
    assert windows.screen_width == 1920
    assert windows.screen_height == 1080
    assert "Arial" in windows.fonts
    assert macos.timezone == "America/Los_Angeles"
    assert macos.screen_height == 900
    assert "Menlo" in macos.fonts


def test_random_persona_stays_on_firefox_engines() -> None:
    first = select_persona("random", rng=random.Random(7))
    second = select_persona("random", rng=random.Random(7))
    assert first == second
    assert first.key in {"firefox-linux", "firefox-windows", "firefox-macos"}
    assert len(FINGERPRINT_PERSONAS) == 10


def test_unknown_persona_fails_closed() -> None:
    with pytest.raises(ConfigError, match="unknown fingerprint persona"):
        select_persona("not-a-persona")


def test_persona_preferences_do_not_weaken_webrtc() -> None:
    persona = select_persona("firefox-linux")
    preferences = persona_preferences(persona)
    assert preferences["general.useragent.override"] == persona.ua
    assert preferences["general.useragent.locale"] == persona.locale
    assert preferences["intl.accept_languages"] == persona.languages
    assert preferences["privacy.window.maxInnerWidth"] == persona.screen_width
    assert preferences["privacy.window.maxInnerHeight"] == persona.screen_height
    assert preferences["font.system.whitelist"] == persona.fonts
    assert not any(key.startswith("media.peerconnection") for key in preferences)
    assert not any(key.startswith("media.navigator") for key in preferences)


def test_prepare_writes_coherent_persona(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    paths = _paths(tmp_path / "session")
    persona = select_persona("firefox-macos")
    session = SessionProfile(
        paths=paths,
        profile=profile,
        runner=FakeRunner(),
        uid=getattr(os, 'getuid', lambda: 1000)(),
        gid=getattr(os, 'getgid', lambda: 1000)(),
        require_verifier=False,
        persona=persona,
    )
    session.prepare(mount=False)
    user_js = (paths.profile / "user.js").read_text(encoding="utf-8")
    assert f'user_pref("general.useragent.override", {json.dumps(persona.ua)});' in user_js
    assert f'user_pref("intl.accept_languages", {json.dumps(persona.languages)});' in user_js
    assert f'user_pref("privacy.window.maxInnerHeight", {persona.screen_height});' in user_js
    assert f'user_pref("font.system.whitelist", {json.dumps(persona.fonts)});' in user_js
    assert 'user_pref("media.peerconnection.enabled", false);' in user_js
    session.cleanup()
