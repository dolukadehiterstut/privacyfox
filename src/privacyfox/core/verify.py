"""Exit-address verification.

The real address is measured on the host with a direct HTTPS request that
ignores proxy environment variables.  The tunneled address is measured by the
companion verifier extension inside Firefox; it reports through a
native-messaging host to a JSON file in the session tmpfs.

A session is only declared protected when both addresses are public IPv4
addresses and they differ.  Every other outcome fails closed.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from privacyfox.constants import (
    IP_ECHO_ENDPOINTS,
    USER_AGENT,
    VERIFICATION_FILENAME,
    VERIFY_REQUEST_FILENAME,
    VERIFY_TIMEOUT_SECONDS,
)
from privacyfox.models import VerificationResult

_LOG = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class NativeResult:
    ip: str | None
    error: str | None
    endpoint: str | None
    checked_at: datetime | None
    received_at: datetime


def public_ipv4(value: str) -> str:
    address = ipaddress.ip_address(value.strip())
    if address.version != 4:
        raise ValueError("not an IPv4 address")
    if not address.is_global:
        raise ValueError("not a public address")
    return str(address)


def fetch_real_ip(
    *,
    timeout: float = 5.0,
    endpoints: Iterable[str] = IP_ECHO_ENDPOINTS,
) -> str | None:
    """Return the host's public IPv4 address, or ``None``.

    The opener explicitly disables proxy environment variables: the host
    address must be measured directly, not through whatever proxy the user
    happens to have configured.
    """

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for url in endpoints:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "text/plain"},
        )
        try:
            with opener.open(request, timeout=timeout) as response:
                text = response.read(128).decode("utf-8", "replace").strip()
            return public_ipv4(text)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            _LOG.debug("real-IP endpoint %s failed: %s", url, exc)
            continue
    return None


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def read_result(path: Path) -> NativeResult | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    received = _parse_time(raw.get("received_at"))
    if received is None:
        try:
            received = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
        except OSError:
            received = datetime.now(UTC)
    ip_raw = raw.get("ip")
    ip: str | None = None
    if isinstance(ip_raw, str):
        try:
            ip = public_ipv4(ip_raw)
        except ValueError:
            ip = None
    error = raw.get("error") if isinstance(raw.get("error"), str) else None
    endpoint = raw.get("endpoint") if isinstance(raw.get("endpoint"), str) else None
    return NativeResult(
        ip=ip,
        error=error,
        endpoint=endpoint,
        checked_at=_parse_time(raw.get("checked_at")),
        received_at=received,
    )


def request_check(runtime_dir: Path) -> Path:
    path = runtime_dir / VERIFY_REQUEST_FILENAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{time.time():.6f}\n", encoding="ascii")
    os.utime(path, None)
    return path


def compare(real_ip: str | None, exit_ip: str | None, detail: str = "") -> VerificationResult:
    now = datetime.now(UTC)
    if real_ip is None:
        return VerificationResult(None, exit_ip, False, now, detail or "real address unknown")
    if exit_ip is None:
        return VerificationResult(real_ip, None, False, now, detail or "exit address unknown")
    try:
        real = public_ipv4(real_ip)
        exit_address = public_ipv4(exit_ip)
    except ValueError as exc:
        return VerificationResult(real_ip, exit_ip, False, now, str(exc))
    if real == exit_address:
        return VerificationResult(
            real,
            exit_address,
            False,
            now,
            "exit address equals the real address; the tunnel is not active",
        )
    return VerificationResult(real, exit_address, True, now, detail)


def wait_for_result(
    runtime_dir: Path,
    *,
    real_ip: str | None,
    timeout: float = VERIFY_TIMEOUT_SECONDS,
    interval: float = 0.25,
    cancel: threading.Event | None = None,
) -> VerificationResult:
    """Ask the verifier for a fresh measurement and wait for it.

    The request file is written before the deadline starts.  A result is only
    accepted if the native host received it after the request, which prevents
    a stale answer from a previous check being mistaken for a live one.
    """

    requested_at = datetime.now(UTC)
    request_check(runtime_dir)
    result_path = runtime_dir / VERIFICATION_FILENAME
    deadline = time.monotonic() + timeout
    last_error = "no response from the verifier extension"

    while time.monotonic() < deadline:
        if cancel is not None and cancel.is_set():
            return compare(real_ip, None, "cancelled")
        result = read_result(result_path)
        if result is not None and result.received_at >= requested_at:
            if result.ip is not None:
                return compare(real_ip, result.ip)
            if result.error:
                last_error = result.error
        time.sleep(interval)

    return compare(real_ip, None, last_error)


def check_now(
    runtime_dir: Path,
    *,
    real_ip: str | None,
    timeout: float = VERIFY_TIMEOUT_SECONDS,
    cancel: threading.Event | None = None,
) -> VerificationResult:
    return wait_for_result(
        runtime_dir, real_ip=real_ip, timeout=timeout, cancel=cancel
    )
