from __future__ import annotations

import sys
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PlatformInfo:
    name: str
    supported: bool
    reason: str = ""


def current_platform() -> PlatformInfo:
    if sys.platform.startswith("linux"):
        return PlatformInfo(name="linux", supported=True)
    if sys.platform == "win32":
        # Windows backend is under active development; only Windows 11 is targeted.
        return PlatformInfo(name="windows", supported=True, reason="windows11-targeted")
    return PlatformInfo(name=sys.platform, supported=False, reason="unsupported-platform")
