"""Small helpers shared by the rest of the package."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import secrets
from collections.abc import Iterable
from pathlib import Path

from privacyfox.constants import FIREFOX_BINARY_CANDIDATES, SESSION_ID_LENGTH

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def new_session_id() -> str:
    """Return a short, unguessable identifier used in interface names."""

    return secrets.token_hex(SESSION_ID_LENGTH // 2)


def is_valid_slug(value: str) -> bool:
    return bool(_SLUG_RE.match(value))


def is_valid_hostname(value: str) -> bool:
    if not value or len(value) > 253:
        return False
    return bool(_HOSTNAME_RE.match(value))


def parse_ipv4(value: str) -> str:
    """Return the canonical form of an IPv4 address or raise ``ValueError``."""

    address = ipaddress.ip_address(value)
    if address.version != 4:
        raise ValueError(f"only IPv4 is supported, got {value!r}")
    return str(address)


def is_ipv4(value: str) -> bool:
    try:
        parse_ipv4(value)
    except ValueError:
        return False
    return True


def sha256_file(path: Path, *, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_first_executable(candidates: Iterable[str | Path]) -> Path | None:
    for candidate in candidates:
        path = Path(candidate)
        if path.is_file() and os.access(path, os.X_OK):
            return path
    return None


def find_firefox() -> Path | None:
    override = os.environ.get("PRIVACYFOX_FIREFOX")
    if override:
        path = Path(override)
        return path if path.is_file() else None
    return find_first_executable(FIREFOX_BINARY_CANDIDATES)


def truncate(text: str, limit: int = 120) -> str:
    text = text.strip().replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"
