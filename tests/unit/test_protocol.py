from __future__ import annotations

from datetime import UTC, datetime

import pytest

from privacyfox.errors import HelperError
from privacyfox.helper.protocol import (
    decode,
    encode,
    error_response,
    ok_response,
    status_from_payload,
    status_payload,
    verification_from_payload,
    verification_payload,
)
from privacyfox.models import (
    SessionState,
    StatusSnapshot,
    VerificationResult,
)


def test_encode_decode_roundtrip() -> None:
    message = {"id": 1, "command": "ping"}
    assert decode(encode(message)) == message


def test_decode_rejects_invalid_json() -> None:
    with pytest.raises(HelperError):
        decode("{")


def test_decode_rejects_non_object() -> None:
    with pytest.raises(HelperError):
        decode("[]")


def test_status_roundtrip() -> None:
    verification = VerificationResult(
        real_ip="8.8.8.8",
        exit_ip="1.1.1.1",
        tunneled=True,
        checked_at=datetime(2026, 1, 1, tzinfo=UTC),
        detail="ok",
    )
    snapshot = StatusSnapshot(
        state=SessionState.PROTECTED,
        message="Protected",
        profile_slug="test",
        profile_name="Test VPN",
        real_ip="8.8.8.8",
        exit_ip="1.1.1.1",
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        verification=verification,
    )
    restored = status_from_payload(status_payload(snapshot))
    assert restored.state is SessionState.PROTECTED
    assert restored.message == "Protected"
    assert restored.verification is not None
    assert restored.verification.tunneled is True


def test_verification_roundtrip() -> None:
    result = VerificationResult(
        real_ip="8.8.8.8",
        exit_ip=None,
        tunneled=False,
        checked_at=datetime(2026, 1, 1, tzinfo=UTC),
        detail="no answer",
    )
    restored = verification_from_payload(verification_payload(result))
    assert restored.real_ip == "8.8.8.8"
    assert restored.exit_ip is None
    assert restored.detail == "no answer"


def test_response_helpers() -> None:
    assert ok_response(7, {"x": 1}) == {"id": 7, "ok": True, "result": {"x": 1}}
    assert error_response(7, "bad") == {"id": 7, "ok": False, "error": "bad"}


def test_status_payload_handles_unknown_state() -> None:
    snapshot = status_from_payload({"state": "nonsense", "message": "x"})
    assert snapshot.state is SessionState.ERROR
