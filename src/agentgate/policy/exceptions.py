"""Exceptions raised during policy loading and schema validation."""

from __future__ import annotations


class PolicyError(Exception):
    """Base error for all policy loading and validation failures."""


class PolicyLoadError(PolicyError):
    """Raised when a YAML policy cannot be read or parsed safely."""


class PolicyValidationError(PolicyError):
    """Raised when a parsed policy violates schema or security constraints."""
