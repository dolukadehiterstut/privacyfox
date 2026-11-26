"""Exception hierarchy.

Every failure that the user can meaningfully act on derives from
:class:`PrivacyFoxError`.  The GUI catches that base class and shows the
message; unexpected exceptions are allowed to propagate so that bugs are not
silently swallowed.
"""

from __future__ import annotations


class PrivacyFoxError(Exception):
    """Base class for all expected privacyFox failures."""


class ConfigError(PrivacyFoxError):
    """An extension profile or user setting is invalid."""


class ProfileNotFoundError(ConfigError):
    """The requested profile does not exist."""


class DependencyError(PrivacyFoxError):
    """A required external program or kernel feature is missing."""


class CommandError(PrivacyFoxError):
    """An ``ip``, ``nft`` or ``sysctl`` invocation failed."""

    def __init__(self, argv: tuple[str, ...], returncode: int, stderr: str) -> None:
        self.argv = argv
        self.returncode = returncode
        self.stderr = stderr.strip()
        rendered = " ".join(argv)
        detail = f": {self.stderr}" if self.stderr else ""
        super().__init__(f"command failed ({returncode}): {rendered}{detail}")


class FirewallError(PrivacyFoxError):
    """nftables rejected a ruleset or could not be applied."""


class NetworkError(PrivacyFoxError):
    """Creating or tearing down the network namespace failed."""


class NamespaceExistsError(NetworkError):
    """A namespace with the generated name already exists."""


class DnsError(PrivacyFoxError):
    """The pinned hosts file could not be built."""


class ProfileError(PrivacyFoxError):
    """The ephemeral Firefox profile could not be prepared."""


class ExtensionError(PrivacyFoxError):
    """An extension could not be verified, installed or loaded."""


class ExtensionHashMismatchError(ExtensionError):
    """The XPI on disk does not match the pinned SHA-256 digest."""


class VerificationError(PrivacyFoxError):
    """The tunnel could not be verified and the session was stopped."""


class HelperError(PrivacyFoxError):
    """The privileged helper refused or failed a request."""


class SessionError(PrivacyFoxError):
    """The session state machine was driven into an invalid transition."""


class TeardownError(PrivacyFoxError):
    """One or more teardown steps failed; the message lists all of them."""
