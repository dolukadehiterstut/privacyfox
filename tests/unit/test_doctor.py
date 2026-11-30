from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from helpers import make_xpi
from privacyfox.config import Settings
from privacyfox.core import doctor
from privacyfox.core.doctor import (
    CheckResult,
    CheckStatus,
    DoctorReport,
    _check_display,
    _check_firefox,
    _check_kernel,
    _check_privileges,
    _check_profiles,
    _check_programs,
    _check_sandbox,
    _check_verifier,
    run_checks,
)
from privacyfox.util import sha256_file


def settings_for(tmp_path: Path) -> Settings:
    return Settings(
        profile_dirs=(tmp_path / "profiles",),
        helper_path=tmp_path / "helper",
        firefox_path=None,
        runtime_dir=tmp_path / "run",
        verifier_xpi=tmp_path / "verifier.xpi",
        native_host_path=tmp_path / "native-host",
        require_verification=False,
    )


def write_profile(
    directory: Path,
    *,
    slug: str = "test",
    addon_id: str = "test@example.invalid",
    xpi: Path | None = None,
    digest: str | None = None,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    archive = xpi or make_xpi(directory / f"{slug}.xpi", addon_id=addon_id)
    payload = {
        "slug": slug,
        "name": "Test VPN",
        "addon_id": addon_id,
        "description": "Test",
        "homepage": "https://example.invalid/",
        "xpi": archive.name,
        "xpi_sha256": digest or sha256_file(archive),
        "requires_account": False,
        "auto_start": True,
        "endpoints": [
            {"host": "proxy.example.invalid", "ips": ["203.0.113.10"], "ports": [443]}
        ],
    }
    path = directory / f"{slug}.yaml"
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def test_unprivileged_user_is_ok() -> None:
    result = _check_privileges(1000)
    assert result.status is CheckStatus.OK


def test_root_is_a_warning() -> None:
    result = _check_privileges(0)
    assert result.status is CheckStatus.WARN
    assert "root" in result.detail


def test_old_kernel_fails_noswap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(doctor, "_NETNS_DIR", tmp_path / "netns")
    (tmp_path / "netns").mkdir()
    results = _check_kernel("6.4.12-arch1-1")
    noswap = next(item for item in results if item.name == "tmpfs noswap")
    assert noswap.status is CheckStatus.FAIL
    assert "6.5" in noswap.detail


def test_new_kernel_passes_noswap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(doctor, "_NETNS_DIR", tmp_path / "netns")
    monkeypatch.setattr(doctor, "IPV4_FORWARD_SYSCTL", tmp_path / "ip_forward")
    (tmp_path / "netns").mkdir()
    (tmp_path / "ip_forward").write_text("0\n")
    results = _check_kernel("7.3.4-arch1-2")
    statuses = {item.name: item.status for item in results}
    assert statuses["tmpfs noswap"] is CheckStatus.OK
    assert statuses["network namespaces"] is CheckStatus.OK


def test_missing_netns_dir_fails(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(doctor, "_NETNS_DIR", tmp_path / "missing")
    results = _check_kernel("7.3.4")
    netns = next(item for item in results if item.name == "network namespaces")
    assert netns.status is CheckStatus.FAIL


def test_missing_programs_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    results = _check_programs()
    programs = next(item for item in results if item.name == "programs")
    assert programs.status is CheckStatus.FAIL
    polkit = next(item for item in results if item.name == "polkit")
    assert polkit.status is CheckStatus.WARN


def test_sandbox_warns_when_explicitly_disabled(tmp_path: Path) -> None:
    settings = replace(settings_for(tmp_path), sandbox="none")
    result = _check_sandbox(settings)
    assert result.status is CheckStatus.WARN
    assert "disabled" in result.detail


def test_sandbox_fails_when_bwrap_is_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)
    result = _check_sandbox(settings_for(tmp_path))
    assert result.status is CheckStatus.FAIL
    assert "bwrap" in result.detail


def test_sandbox_is_ok_with_bwrap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(doctor.shutil, "which", lambda _name: "/usr/bin/bwrap")
    result = _check_sandbox(settings_for(tmp_path))
    assert result.status is CheckStatus.OK


def test_wayland_display_is_ok() -> None:
    result = _check_display({"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"})
    assert result.status is CheckStatus.OK
    assert "Wayland" in result.detail


def test_x11_display_is_a_warning() -> None:
    result = _check_display({"DISPLAY": ":0"})
    assert result.status is CheckStatus.WARN
    assert "X11" in result.detail
    assert "Wayland" in result.remedy


def test_missing_display_is_a_warning() -> None:
    result = _check_display({})
    assert result.status is CheckStatus.WARN
    assert "no DISPLAY" in result.detail


def test_run_checks_includes_display_check(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    report = run_checks(
        settings,
        euid=1000,
        kernel_release="6.8.0",
        environment={"DISPLAY": ":0"},
    )
    display = next(check for check in report.checks if check.name == "display")
    assert display.status is CheckStatus.WARN
    assert "X11" in display.detail


def test_missing_firefox_fails(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(doctor, "find_firefox", lambda: None)
    result = _check_firefox(settings_for(tmp_path))
    assert result.status is CheckStatus.FAIL
    assert "Firefox" in result.detail


def test_report_ok_only_when_no_failures() -> None:
    report = DoctorReport(
        (
            CheckResult("a", CheckStatus.OK, "fine"),
            CheckResult("b", CheckStatus.WARN, "careful", "do something"),
        )
    )
    assert report.ok
    assert report.failures == ()
    assert len(report.warnings) == 1
    rendered = report.render()
    assert "careful" in rendered
    assert "→ do something" in rendered


def test_report_reports_failure() -> None:
    report = DoctorReport(
        (CheckResult("a", CheckStatus.FAIL, "broken", "fix it"),)
    )
    assert not report.ok
    assert len(report.failures) == 1
    assert "✗" in report.render()


def test_profiles_check_fails_when_empty(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    settings.profile_dirs[0].mkdir(parents=True)
    result = _check_profiles(settings)
    assert result.status is CheckStatus.FAIL
    assert "no valid profiles" in result.detail


def test_profiles_check_passes_with_pinned_signed_xpi(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    write_profile(settings.profile_dirs[0])
    result = _check_profiles(settings)
    assert result.status is CheckStatus.OK, result.detail
    assert "test" in result.detail


def test_profiles_check_detects_digest_mismatch(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    write_profile(settings.profile_dirs[0], digest="0" * 64)
    result = _check_profiles(settings)
    assert result.status is CheckStatus.FAIL
    assert "SHA-256" in result.detail


def test_profiles_check_detects_unsigned_xpi(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    unsigned = make_xpi(settings.profile_dirs[0] / "test.xpi", signed=False)
    write_profile(settings.profile_dirs[0], xpi=unsigned)
    result = _check_profiles(settings)
    assert result.status is CheckStatus.FAIL
    assert "not signed" in result.detail


def test_verifier_disabled_is_a_warning(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    results = _check_verifier(settings)
    assert any(item.status is CheckStatus.WARN for item in results)


def test_verifier_missing_xpi_fails(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    settings = replace(settings, require_verification=True)
    results = _check_verifier(settings)
    xpi = next(item for item in results if item.name == "verifier extension")
    assert xpi.status is CheckStatus.FAIL
    assert "missing" in xpi.detail


def test_verifier_unsigned_xpi_fails(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    settings = replace(settings, require_verification=True)
    make_xpi(settings.verifier_xpi, addon_id=doctor.VERIFIER_ADDON_ID, signed=False)
    settings.native_host_path.write_text("#!/bin/sh\n")
    settings.native_host_path.chmod(0o755)
    results = _check_verifier(settings)
    xpi = next(item for item in results if item.name == "verifier extension")
    assert xpi.status is CheckStatus.FAIL
    assert "not signed" in xpi.detail


def test_verifier_valid_but_unpinned_warns(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    settings = replace(settings, require_verification=True)
    make_xpi(settings.verifier_xpi, addon_id=doctor.VERIFIER_ADDON_ID)
    settings.native_host_path.write_text("#!/bin/sh\n")
    settings.native_host_path.chmod(0o755)
    results = _check_verifier(settings)
    xpi = next(item for item in results if item.name == "verifier extension")
    assert xpi.status is CheckStatus.WARN
    assert "sidecar" in xpi.detail


def test_verifier_valid_and_pinned_is_ok(tmp_path: Path) -> None:
    settings = settings_for(tmp_path)
    settings = replace(settings, require_verification=True)
    make_xpi(settings.verifier_xpi, addon_id=doctor.VERIFIER_ADDON_ID)
    Path(str(settings.verifier_xpi) + ".sha256").write_text(
        sha256_file(settings.verifier_xpi) + "  verifier.xpi\n"
    )
    settings.native_host_path.write_text("#!/bin/sh\n")
    settings.native_host_path.chmod(0o755)
    results = _check_verifier(settings)
    statuses = {item.name: item.status for item in results}
    assert statuses["verifier extension"] is CheckStatus.OK
    assert statuses["verifier native host"] is CheckStatus.OK
