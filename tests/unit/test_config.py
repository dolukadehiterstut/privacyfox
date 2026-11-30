from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from helpers import make_profile, make_xpi
from privacyfox.config import (
    ProfileCatalog,
    default_ports,
    load_profile,
    pinned_ip_allowlist,
    resolve_profile,
)
from privacyfox.errors import ConfigError, ProfileNotFoundError
from privacyfox.models import Endpoint
from privacyfox.util import sha256_file


def write_yaml(tmp_path: Path, payload: dict) -> Path:
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def base_payload(tmp_path: Path) -> dict:
    xpi = make_xpi(tmp_path / "extension.xpi", addon_id="test@example.invalid")
    return {
        "slug": "test",
        "name": "Test VPN",
        "addon_id": "test@example.invalid",
        "description": "Test",
        "homepage": "https://example.invalid/",
        "xpi": "extension.xpi",
        "xpi_sha256": sha256_file(xpi),
        "requires_account": False,
        "auto_start": True,
        "endpoints": [
            {"host": "proxy.example.invalid", "ips": ["203.0.113.10"], "ports": [443]}
        ],
        "preferences": {"network.proxy.type": 1},
        "managed_storage": {"autoConnect": True},
    }


def test_load_valid_profile(tmp_path: Path) -> None:
    payload = base_payload(tmp_path)
    profile = load_profile(write_yaml(tmp_path, payload))
    assert profile.slug == "test"
    assert profile.addon_id == "test@example.invalid"
    assert profile.xpi == (tmp_path / "extension.xpi").resolve()
    assert profile.endpoints[0].ips == ("203.0.113.10",)
    assert profile.managed_storage == {"autoConnect": True}
    assert profile.all_ips() == ("203.0.113.10",)
    assert profile.dns_map() == {"proxy.example.invalid": "203.0.113.10"}
    assert default_ports(profile) == (443,)


def test_account_profiles_are_rejected(tmp_path: Path) -> None:
    payload = base_payload(tmp_path)
    payload["requires_account"] = True
    with pytest.raises(ConfigError, match="account"):
        load_profile(write_yaml(tmp_path, payload))


def test_manual_start_profiles_are_rejected(tmp_path: Path) -> None:
    payload = base_payload(tmp_path)
    payload["auto_start"] = False
    with pytest.raises(ConfigError, match="auto-start"):
        load_profile(write_yaml(tmp_path, payload))


def test_sha_must_be_pinned(tmp_path: Path) -> None:
    payload = base_payload(tmp_path)
    payload["xpi_sha256"] = "abc"
    with pytest.raises(ConfigError, match="xpi_sha256"):
        load_profile(write_yaml(tmp_path, payload))


def test_ipv6_endpoint_is_rejected(tmp_path: Path) -> None:
    payload = base_payload(tmp_path)
    payload["endpoints"][0]["ips"] = ["2001:db8::1"]
    with pytest.raises(ConfigError, match="IPv4"):
        load_profile(write_yaml(tmp_path, payload))


def test_bad_hostname_is_rejected(tmp_path: Path) -> None:
    payload = base_payload(tmp_path)
    payload["endpoints"][0]["host"] = "not a host"
    with pytest.raises(ConfigError, match="host"):
        load_profile(write_yaml(tmp_path, payload))


def test_ip_literal_endpoint_needs_no_ips(tmp_path: Path) -> None:
    payload = base_payload(tmp_path)
    payload["endpoints"] = [{"host": "203.0.113.11", "ports": [443]}]
    profile = load_profile(write_yaml(tmp_path, payload))
    assert profile.endpoints[0].ips == ("203.0.113.11",)


def test_resolve_profile_validates_resolver_answers_against_allowlist(
    tmp_path: Path,
) -> None:
    profile = make_profile(
        tmp_path,
        endpoints=(
            Endpoint("proxy.example.invalid", ("203.0.113.10",), (443,)),
            Endpoint("cdn.example.invalid", (), (443,)),
        ),
    )
    assert pinned_ip_allowlist(profile) == frozenset({"203.0.113.10"})
    resolved = resolve_profile(
        profile, lambda _host: ["203.0.113.10", "203.0.113.10"]
    )
    assert resolved.endpoints[0].ips == ("203.0.113.10",)
    assert resolved.endpoints[1].ips == ("203.0.113.10",)


def test_resolve_profile_rejects_unpinned_resolver_answer(tmp_path: Path) -> None:
    profile = make_profile(
        tmp_path,
        endpoints=(
            Endpoint("proxy.example.invalid", ("203.0.113.10",), (443,)),
            Endpoint("cdn.example.invalid", (), (443,)),
        ),
    )
    with pytest.raises(ConfigError, match="unpinned"):
        resolve_profile(profile, lambda _host: ["198.51.100.7"])


def test_resolve_profile_fails_without_a_pinned_allowlist(tmp_path: Path) -> None:
    profile = make_profile(
        tmp_path,
        endpoints=(Endpoint("cdn.example.invalid", (), (443,)),),
    )
    with pytest.raises(ConfigError, match="no pinned IPv4 endpoints"):
        resolve_profile(profile, lambda _host: ["203.0.113.10"])


def test_pinned_allowlist_includes_ip_literals(tmp_path: Path) -> None:
    profile = make_profile(
        tmp_path,
        endpoints=(Endpoint("203.0.113.11", (), (443,)),),
    )
    assert pinned_ip_allowlist(profile) == frozenset({"203.0.113.11"})


def test_resolve_profile_keeps_pinned_ips(tmp_path: Path) -> None:
    profile = make_profile(tmp_path)
    called = False

    def resolver(_host: str) -> list[str]:
        nonlocal called
        called = True
        return ["198.51.100.7"]

    resolved = resolve_profile(profile, resolver)
    assert resolved.endpoints[0].ips == ("203.0.113.10",)
    assert not called


def test_resolve_profile_fails_closed(tmp_path: Path) -> None:
    profile = make_profile(
        tmp_path,
        endpoints=(
            Endpoint("vpn.example.invalid", ("203.0.113.10",), (443,)),
            Endpoint("proxy.example.invalid", (), (443,)),
        ),
    )

    def resolver(_host: str) -> list[str]:
        raise OSError("no DNS")

    with pytest.raises(ConfigError, match="cannot resolve"):
        resolve_profile(profile, resolver)


def test_catalog_skips_invalid_profiles(tmp_path: Path) -> None:
    payload = base_payload(tmp_path)
    write_yaml(tmp_path, payload)
    (tmp_path / "broken.yaml").write_text("slug: [", encoding="utf-8")
    catalog = ProfileCatalog.load([tmp_path])
    assert catalog.slugs() == ("test",)
    with pytest.raises(ProfileNotFoundError):
        catalog.get("missing")


def test_profile_preferences_cannot_weaken_locked_prefs(tmp_path: Path) -> None:
    from privacyfox.core.policies import merged_preferences

    profile = make_profile(tmp_path, preferences={"media.peerconnection.enabled": True})
    with pytest.raises(ConfigError, match="locked preference"):
        merged_preferences(profile)
