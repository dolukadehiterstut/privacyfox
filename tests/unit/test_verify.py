from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from privacyfox.core.verify import (
    compare,
    public_ipv4,
    read_result,
    request_check,
    wait_for_result,
)


def test_public_ipv4_accepts_global_address() -> None:
    assert public_ipv4("8.8.8.8") == "8.8.8.8"


@pytest.mark.parametrize("value", ["192.168.1.1", "10.0.0.1", "127.0.0.1", "2001:db8::1"])
def test_public_ipv4_rejects_non_global(value: str) -> None:
    with pytest.raises(ValueError):
        public_ipv4(value)


def test_compare_detects_tunnel() -> None:
    result = compare("8.8.8.8", "1.1.1.1")
    assert result.tunneled is True
    assert result.real_ip == "8.8.8.8"
    assert result.exit_ip == "1.1.1.1"


def test_compare_detects_leak() -> None:
    result = compare("8.8.8.8", "8.8.8.8")
    assert result.tunneled is False
    assert "equals" in result.detail


def test_compare_unknown_real_ip_fails_closed() -> None:
    result = compare(None, "1.1.1.1")
    assert result.tunneled is False
    assert "unknown" in result.detail


def test_read_result_parses_native_record(tmp_path: Path) -> None:
    path = tmp_path / "verification.json"
    path.write_text(
        json.dumps(
            {
                "ip": "1.1.1.1",
                "error": None,
                "endpoint": "https://api.ipify.org?format=text",
                "checked_at": "2026-01-01T00:00:00+00:00",
                "received_at": "2026-01-01T00:00:01+00:00",
            }
        )
    )
    result = read_result(path)
    assert result is not None
    assert result.ip == "1.1.1.1"
    assert result.received_at.year == 2026


def test_read_result_ignores_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "verification.json"
    path.write_text("{")
    assert read_result(path) is None


def test_request_check_creates_file(tmp_path: Path) -> None:
    path = request_check(tmp_path)
    assert path.is_file()
    assert path.name == "verify.request"


def test_wait_for_result_accepts_fresh_answer(tmp_path: Path) -> None:
    request_path = tmp_path / "verify.request"
    result_path = tmp_path / "verification.json"

    def writer() -> None:
        deadline = time.monotonic() + 2
        while not request_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.05)
        result_path.write_text(
            json.dumps(
                {
                    "ip": "1.1.1.1",
                    "error": None,
                    "endpoint": "test",
                    "checked_at": datetime.now(UTC).isoformat(),
                    "received_at": datetime.now(UTC).isoformat(),
                }
            )
        )

    thread = threading.Thread(target=writer)
    thread.start()
    result = wait_for_result(tmp_path, real_ip="8.8.8.8", timeout=2.0, interval=0.01)
    thread.join()
    assert result.tunneled is True
    assert result.exit_ip == "1.1.1.1"


def test_wait_for_result_times_out(tmp_path: Path) -> None:
    result = wait_for_result(tmp_path, real_ip="8.8.8.8", timeout=0.1, interval=0.01)
    assert result.tunneled is False
    assert result.exit_ip is None


def test_wait_for_result_can_be_cancelled(tmp_path: Path) -> None:
    cancel = threading.Event()
    cancel.set()
    result = wait_for_result(
        tmp_path, real_ip="8.8.8.8", timeout=2.0, interval=0.01, cancel=cancel
    )
    assert result.tunneled is False
    assert result.detail == "cancelled"
