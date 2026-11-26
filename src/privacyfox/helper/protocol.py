"""Line-delimited JSON protocol between the GUI and the privileged helper.

The GUI starts the helper through ``pkexec``.  The helper inherits the GUI's
stdin/stdout pipes, so no socket path, abstract namespace or authorization
cookie is needed.  Messages are newline-delimited JSON; the helper writes
responses and unsolicited status events on stdout and nothing else.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from privacyfox.errors import HelperError
from privacyfox.models import (
    SessionState,
    StatusSnapshot,
    VerificationResult,
)

MAX_MESSAGE_BYTES = 1 << 20


def encode(message: Mapping[str, Any]) -> str:
    return json.dumps(message, separators=(",", ":"), ensure_ascii=False) + "\n"


def decode(line: str) -> dict[str, Any]:
    if len(line.encode("utf-8")) > MAX_MESSAGE_BYTES:
        raise HelperError("helper message is too large")
    try:
        payload = json.loads(line)
    except json.JSONDecodeError as exc:
        raise HelperError(f"invalid JSON from helper: {exc}") from exc
    if not isinstance(payload, dict):
        raise HelperError("helper message must be a JSON object")
    return payload


def ok_response(request_id: int, result: Any = None) -> dict[str, Any]:
    return {"id": request_id, "ok": True, "result": result}


def error_response(request_id: int, message: str) -> dict[str, Any]:
    return {"id": request_id, "ok": False, "error": message}


def status_event(snapshot: StatusSnapshot) -> dict[str, Any]:
    return {"event": "status", "status": status_payload(snapshot)}


def verification_event(result: VerificationResult) -> dict[str, Any]:
    return {"event": "verification", "verification": verification_payload(result)}


def log_event(message: str, level: str = "info") -> dict[str, Any]:
    return {"event": "log", "level": level, "message": message}


def status_payload(snapshot: StatusSnapshot) -> dict[str, Any]:
    return {
        "state": snapshot.state.value,
        "message": snapshot.message,
        "profile_slug": snapshot.profile_slug,
        "profile_name": snapshot.profile_name,
        "real_ip": snapshot.real_ip,
        "exit_ip": snapshot.exit_ip,
        "started_at": _iso(snapshot.started_at),
        "verification": verification_payload(snapshot.verification)
        if snapshot.verification
        else None,
    }


def verification_payload(result: VerificationResult) -> dict[str, Any]:
    return {
        "real_ip": result.real_ip,
        "exit_ip": result.exit_ip,
        "tunneled": result.tunneled,
        "checked_at": _iso(result.checked_at),
        "detail": result.detail,
    }


def status_from_payload(payload: Mapping[str, Any]) -> StatusSnapshot:
    verification_raw = payload.get("verification")
    verification = (
        verification_from_payload(verification_raw)
        if isinstance(verification_raw, Mapping)
        else None
    )
    try:
        state = SessionState(str(payload.get("state", "error")))
    except ValueError:
        state = SessionState.ERROR
    return StatusSnapshot(
        state=state,
        message=str(payload.get("message", "")),
        profile_slug=_optional_str(payload.get("profile_slug")),
        profile_name=_optional_str(payload.get("profile_name")),
        real_ip=_optional_str(payload.get("real_ip")),
        exit_ip=_optional_str(payload.get("exit_ip")),
        started_at=_parse_iso(payload.get("started_at")),
        verification=verification,
    )


def verification_from_payload(payload: Mapping[str, Any]) -> VerificationResult:
    return VerificationResult(
        real_ip=_optional_str(payload.get("real_ip")),
        exit_ip=_optional_str(payload.get("exit_ip")),
        tunneled=bool(payload.get("tunneled", False)),
        checked_at=_parse_iso(payload.get("checked_at")) or datetime.now(UTC),
        detail=str(payload.get("detail", "")),
    )


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _optional_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None
