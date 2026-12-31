"""Sanitized exception hierarchy for the AgentGate credential broker.

Broker exceptions must never include raw secret values or unredacted upstream
error details in their messages.
"""

from __future__ import annotations


class BrokerError(Exception):
    """Base error for all credential broker failures."""


class BrokerConfigError(BrokerError):
    """Raised when broker credential mapping configuration is invalid or unreadable."""


class CredentialAuthorizationError(BrokerError):
    """Raised when credential resolution is attempted for an unauthorized request."""


class CredentialResolutionError(BrokerError):
    """Raised when a required scoped credential cannot be safely resolved."""


__all__ = [
    "BrokerConfigError",
    "BrokerError",
    "CredentialAuthorizationError",
    "CredentialResolutionError",
]
