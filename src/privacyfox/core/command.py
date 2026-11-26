"""Thin, testable wrappers around the external tools.

privacyFox shells out to ``ip`` and ``nft`` rather than embedding netlink
code.  The commands are short, visible in the process list while they run,
and easy to reproduce by hand.  A protocol-based runner keeps the network
modules unit-testable without root.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from privacyfox.constants import COMMAND_TIMEOUT_SECONDS
from privacyfox.errors import CommandError, DependencyError

_LOG = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class CommandRunner(Protocol):
    """The seam used by every module that touches the host network."""

    def run(
        self,
        argv: Sequence[str],
        *,
        check: bool = True,
        input_text: str | None = None,
        timeout: float | None = None,
    ) -> CommandResult:
        ...


class SubprocessRunner:
    """Run commands with a hard timeout and no shell."""

    def run(
        self,
        argv: Sequence[str],
        *,
        check: bool = True,
        input_text: str | None = None,
        timeout: float | None = None,
    ) -> CommandResult:
        command = tuple(argv)
        _LOG.debug("exec: %s", " ".join(command))
        try:
            completed = subprocess.run(
                command,
                input=input_text,
                text=True,
                capture_output=True,
                check=False,
                timeout=timeout or COMMAND_TIMEOUT_SECONDS,
            )
        except FileNotFoundError as exc:
            raise DependencyError(f"required program not found: {command[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            raise CommandError(command, -1, f"timed out after {timeout}s") from exc
        except OSError as exc:
            raise CommandError(command, -1, str(exc)) from exc

        result = CommandResult(
            argv=command,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )
        if check and not result.ok:
            raise CommandError(command, result.returncode, result.stderr)
        return result


def require_programs(*names: str) -> None:
    """Fail early with a useful message when a dependency is absent."""

    missing = [name for name in names if shutil.which(name) is None]
    if missing:
        raise DependencyError(
            "missing required programs: " + ", ".join(sorted(missing))
        )
