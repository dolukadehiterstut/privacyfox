from __future__ import annotations

import json
from pathlib import Path

import pytest

from helpers import make_profile
from privacyfox.core.policies import (
    HARDENING_PREFERENCES,
    LOCKED_PREFERENCES,
    POLICY_LOCKED_PREFERENCES,
    build_policies,
    build_user_js,
    merged_preferences,
    write_policies,
    write_user_js,
)
from privacyfox.errors import ConfigError


def test_user_js_contains_core_hardening(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    text = build_user_js(profile)
    assert 'user_pref("privacy.resistFingerprinting", true);' in text
    assert 'user_pref("privacy.resistFingerprinting.letterboxing", true);' in text
    assert 'user_pref("media.peerconnection.enabled", false);' in text
    assert 'user_pref("browser.cache.disk.enable", false);' in text
    assert 'user_pref("places.history.enabled", false);' in text
    assert 'user_pref("toolkit.telemetry.enabled", false);' in text
    assert text.count('user_pref("privacy.resistFingerprinting", true);') == 1


def test_user_js_disables_webrtc_and_media_devices(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    text = build_user_js(profile)
    required = {
        "media.peerconnection.enabled": "false",
        "media.peerconnection.default_iceservers": '"[]"',
        "media.peerconnection.ice.default_address_only": "true",
        "media.peerconnection.ice.link_local": "false",
        "media.peerconnection.ice.loopback": "false",
        "media.peerconnection.ice.no_host": "true",
        "media.peerconnection.ice.obfuscate_host_addresses": "true",
        "media.peerconnection.ice.obfuscate_host_addresses.blocklist": '""',
        "media.peerconnection.ice.proxy_only": "true",
        "media.peerconnection.ice.proxy_only_if_behind_proxy": "true",
        "media.peerconnection.ice.proxy_only_if_pbmode": "true",
        "media.peerconnection.ice.relay_only": "true",
        "media.peerconnection.turn.disable": "true",
        "media.peerconnection.use_document_iceservers": "false",
        "media.navigator.enabled": "false",
        "media.navigator.mozgetusermedia.enabled": "false",
    }
    for key, value in required.items():
        line = f"user_pref({json.dumps(key)}, {value});"
        assert line in text


def test_webrtc_preferences_are_locked_against_profiles(tmp_path: Path) -> None:
    keys = (
        "media.peerconnection.enabled",
        "media.peerconnection.ice.no_host",
        "media.peerconnection.ice.default_address_only",
        "media.peerconnection.ice.relay_only",
        "media.peerconnection.ice.proxy_only",
        "media.peerconnection.ice.obfuscate_host_addresses",
        "media.peerconnection.turn.disable",
        "media.peerconnection.use_document_iceservers",
        "media.navigator.enabled",
    )
    for key in keys:
        assert key in LOCKED_PREFERENCES
        assert key in POLICY_LOCKED_PREFERENCES
    profile = make_profile(
        tmp_path,
        preferences={"media.peerconnection.ice.no_host": False},
    )
    with pytest.raises(ConfigError, match="locked preference"):
        merged_preferences(profile)


def test_policy_file_locks_webrtc_preferences(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    policies = build_policies(
        profile,
        vpn_xpi_url="file:///tmp/vpn.xpi",
        verifier_xpi_url=None,
    )["policies"]
    preferences = policies["Preferences"]
    for key in (
        "media.peerconnection.enabled",
        "media.peerconnection.ice.no_host",
        "media.peerconnection.ice.proxy_only",
        "media.navigator.enabled",
    ):
        assert preferences[key]["Status"] == "locked"
    assert preferences["media.navigator.enabled"]["Value"] is False


def test_profile_can_add_safe_preferences(tmp_path: Path) -> None:
    profile = make_profile(tmp_path, preferences={"network.proxy.type": 1})
    merged = merged_preferences(profile)
    assert merged["network.proxy.type"] == 1


def test_profile_cannot_override_locked_preference(tmp_path: Path) -> None:
    profile = make_profile(tmp_path, preferences={"media.peerconnection.enabled": True})
    with pytest.raises(ConfigError, match="locked preference"):
        merged_preferences(profile)


def test_policies_pin_extension_and_block_others(tmp_path: Path) -> None:
    profile = make_profile(tmp_path, managed_storage={"autoConnect": True})
    payload = build_policies(
        profile,
        vpn_xpi_url="file:///run/privacyfox/abc/vpn.xpi",
        verifier_xpi_url="file:///run/privacyfox/abc/verifier.xpi",
    )
    policies = payload["policies"]
    settings = policies["ExtensionSettings"]
    assert settings["*"]["installation_mode"] == "blocked"
    vpn = settings[profile.addon_id]
    assert vpn["installation_mode"] == "force_installed"
    assert vpn["install_url"].endswith("vpn.xpi")
    assert vpn["updates_disabled"] is True
    assert vpn["private_browsing"] is True
    assert "verifier@privacyfox.io.github" in settings
    assert policies["3rdparty"] == {profile.addon_id: {"autoConnect": True}}


def test_policies_disable_telemetry_and_safe_browsing(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    policies = build_policies(
        profile,
        vpn_xpi_url="file:///tmp/vpn.xpi",
        verifier_xpi_url=None,
    )["policies"]
    assert policies["DisableTelemetry"] is True
    assert policies["DisableSafeMode"] is True
    assert policies["DNSOverHTTPS"] == {"Enabled": False, "Locked": True}
    assert policies["SanitizeOnShutdown"]["History"] is True
    assert policies["Preferences"]["media.peerconnection.enabled"]["Status"] == "locked"
    assert policies["Preferences"]["media.peerconnection.enabled"]["Value"] is False


def test_no_managed_storage_section_when_absent(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    policies = build_policies(
        profile, vpn_xpi_url="file:///tmp/vpn.xpi", verifier_xpi_url=None
    )["policies"]
    assert "3rdparty" not in policies


def test_write_user_js_and_policies(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    user_js = tmp_path / "profile" / "user.js"
    policies = tmp_path / "policies" / "policies.json"
    write_user_js(user_js, profile)
    write_policies(
        policies,
        build_policies(profile, vpn_xpi_url="file:///tmp/vpn.xpi", verifier_xpi_url=None),
    )
    assert user_js.is_file()
    assert json.loads(policies.read_text())["policies"]["DisableTelemetry"] is True


def test_hardening_set_is_locked_where_it_matters() -> None:
    for key in (
        "privacy.resistFingerprinting",
        "privacy.resistFingerprinting.letterboxing",
        "media.peerconnection.enabled",
        "webgl.disabled",
        "browser.cache.disk.enable",
        "places.history.enabled",
        "toolkit.telemetry.enabled",
    ):
        assert key in HARDENING_PREFERENCES
