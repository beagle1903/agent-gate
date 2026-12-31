"""Adversarial credential-isolation tests for the scoped credential broker."""

from __future__ import annotations

import logging
from typing import Any

import pytest

from agentgate.approval import ApprovalOutcome
from agentgate.broker import (
    BrokerConfigError,
    CredentialAuthorizationError,
    CredentialResolutionError,
    EnvCredentialBroker,
    parse_broker_config_yaml,
)
from agentgate.types import Action, Decision, ToolRequest

SYNTHETIC_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
SYNTHETIC_GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
SYNTHETIC_HIGH_ENTROPY = "k9X2mP7qR4vW8nZ3cB6fH1jL5tY0uD9s"


def _req(tool_name: str = "github_create_issue") -> ToolRequest:
    return ToolRequest(
        tool_name=tool_name,
        arguments={"repo": "agent-gate"},
        session_id="sess-adv",
        agent_id="agent-compromised",
    )


# ---------------------------------------------------------------------------
# Reject hardcoded secrets without echoing them in config errors
# ---------------------------------------------------------------------------


def test_hardcoded_secret_fields_and_prefixes_rejected_without_echo() -> None:
    # 1. Extra field containing a hardcoded secret is rejected and never echoed.
    yaml_with_extra_secret = f"""
    version: "1"
    scopes:
      - id: github-api
        tools: ["github_*"]
        headers:
          - name: Authorization
            env_var: GITHUB_TOKEN
            value: "{SYNTHETIC_GH_TOKEN}"
    """
    with pytest.raises(BrokerConfigError) as exc_extra:
        parse_broker_config_yaml(yaml_with_extra_secret)
    assert SYNTHETIC_GH_TOKEN not in str(exc_extra.value)
    assert SYNTHETIC_GH_TOKEN not in repr(exc_extra.value)

    # 2. Secret smuggled into `prefix` (known format and high-entropy) is rejected without echo.
    for smuggled in (f"Bearer {SYNTHETIC_GH_TOKEN}", SYNTHETIC_AWS_KEY, SYNTHETIC_HIGH_ENTROPY):
        yaml_with_prefix_secret = f"""
        version: "1"
        scopes:
          - id: github-api
            tools: ["github_*"]
            headers:
              - name: Authorization
                env_var: GITHUB_TOKEN
                prefix: "{smuggled}"
        """
        with pytest.raises(BrokerConfigError) as exc_prefix:
            parse_broker_config_yaml(yaml_with_prefix_secret)
        assert smuggled not in str(exc_prefix.value)
        assert SYNTHETIC_GH_TOKEN not in str(exc_prefix.value)
        assert SYNTHETIC_AWS_KEY not in str(exc_prefix.value)
        assert SYNTHETIC_HIGH_ENTROPY not in str(exc_prefix.value)

    # 3. Malformed YAML line containing a secret must never echo the YAML snippet.
    malformed_yaml = f'version: "1"\nscopes: [unclosed {SYNTHETIC_GH_TOKEN}'
    with pytest.raises(BrokerConfigError) as exc_yaml:
        parse_broker_config_yaml(malformed_yaml)
    assert SYNTHETIC_GH_TOKEN not in str(exc_yaml.value)

    # 4. Secret pasted into invalid tool glob must never echo in error.
    bad_glob_yaml = f"""
    version: "1"
    scopes:
      - id: bad
        tools: ["../{SYNTHETIC_GH_TOKEN}"]
        headers: []
    """
    with pytest.raises(BrokerConfigError) as exc_glob:
        parse_broker_config_yaml(bad_glob_yaml)
    assert SYNTHETIC_GH_TOKEN not in str(exc_glob.value)


def test_secret_used_as_unknown_key_or_duplicate_id_never_leaks_in_config_error() -> None:
    # 1. Secret used as an unknown YAML key (top-level and nested) must not leak via err['loc'].
    yaml_unknown_top_key = f"""
    version: "1"
    {SYNTHETIC_GH_TOKEN}: true
    scopes: []
    """
    with pytest.raises(BrokerConfigError) as exc_top:
        parse_broker_config_yaml(yaml_unknown_top_key)
    assert SYNTHETIC_GH_TOKEN not in str(exc_top.value)
    assert "<unknown_field>" in str(exc_top.value)

    yaml_unknown_nested_key = f"""
    version: "1"
    scopes:
      - id: github-api
        tools: ["github_*"]
        headers:
          - name: Authorization
            env_var: GITHUB_TOKEN
            {SYNTHETIC_AWS_KEY}: "ignored"
    """
    with pytest.raises(BrokerConfigError) as exc_nested:
        parse_broker_config_yaml(yaml_unknown_nested_key)
    assert SYNTHETIC_AWS_KEY not in str(exc_nested.value)
    assert "<unknown_field>" in str(exc_nested.value)

    # 2. Secret pasted into duplicate scope IDs must never leak via validator message.
    yaml_dup_scope_id = f"""
    version: "1"
    scopes:
      - id: "{SYNTHETIC_GH_TOKEN}"
        tools: ["github_*"]
        headers: []
      - id: "{SYNTHETIC_GH_TOKEN}"
        tools: ["aws_*"]
        headers: []
    """
    with pytest.raises(BrokerConfigError) as exc_dup_scope:
        parse_broker_config_yaml(yaml_dup_scope_id)
    assert SYNTHETIC_GH_TOKEN not in str(exc_dup_scope.value)
    assert "duplicate credential scope id" in str(exc_dup_scope.value)

    # 3. Secret pasted into duplicate header names must never leak via validator message.
    yaml_dup_header = f"""
    version: "1"
    scopes:
      - id: github-api
        tools: ["github_*"]
        headers:
          - name: "{SYNTHETIC_HIGH_ENTROPY}"
            env_var: TOK_A
          - name: "{SYNTHETIC_HIGH_ENTROPY}"
            env_var: TOK_B
    """
    with pytest.raises(BrokerConfigError) as exc_dup_header:
        parse_broker_config_yaml(yaml_dup_header)
    assert SYNTHETIC_HIGH_ENTROPY not in str(exc_dup_header.value)
    assert "duplicate header binding" in str(exc_dup_header.value)

    # 4. Secret used as a duplicate YAML key must never leak via duplicate-key check.
    yaml_dup_key = f"""
    version: "1"
    {SYNTHETIC_GH_TOKEN}: 1
    {SYNTHETIC_GH_TOKEN}: 2
    scopes: []
    """
    with pytest.raises(BrokerConfigError) as exc_dup_key:
        parse_broker_config_yaml(yaml_dup_key)
    assert SYNTHETIC_GH_TOKEN not in str(exc_dup_key.value)
    assert "<unknown_key>" in str(exc_dup_key.value)


# ---------------------------------------------------------------------------
# CRLF / control-character header injection & malformed secret values
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "poisoned_secret",
    [
        f"{SYNTHETIC_GH_TOKEN}\r\nX-Injected: pwned",
        f"{SYNTHETIC_GH_TOKEN}\n",
        f"{SYNTHETIC_GH_TOKEN}\x00",
        f"\x1b[31m{SYNTHETIC_GH_TOKEN}",
    ],
)
async def test_control_characters_in_secret_fail_closed_without_leaking_value(
    poisoned_secret: str,
) -> None:
    broker = EnvCredentialBroker.from_yaml(
        """
        version: "1"
        scopes:
          - id: github-api
            tools: ["github_*"]
            headers:
              - name: Authorization
                env_var: GITHUB_TOKEN
                prefix: "Bearer "
        """,
        env={"GITHUB_TOKEN": poisoned_secret},
    )

    with pytest.raises(CredentialResolutionError) as exc_info:
        await broker.resolve_authorized_headers(
            _req(),
            Decision(action=Action.ALLOW, rule_id="allow-gh"),
        )

    assert SYNTHETIC_GH_TOKEN not in str(exc_info.value)
    assert "X-Injected" not in str(exc_info.value)
    assert "control characters" in str(exc_info.value)


async def test_non_string_and_raising_secret_provider_never_leak_secret_details() -> None:
    cfg = parse_broker_config_yaml(
        """
        version: "1"
        scopes:
          - id: github-api
            tools: ["github_*"]
            headers:
              - name: Authorization
                env_var: GITHUB_TOKEN
                prefix: "Bearer "
        """
    )

    class _LeakyErrorProvider:
        def get_secret(self, name: str) -> str | None:
            del name
            raise RuntimeError(f"Vault lookup failed with secret {SYNTHETIC_GH_TOKEN}")

    broker_err = EnvCredentialBroker(cfg, secret_provider=_LeakyErrorProvider())
    with pytest.raises(CredentialResolutionError) as exc_err:
        await broker_err.resolve_authorized_headers(
            _req(),
            Decision(action=Action.ALLOW, rule_id="allow-gh"),
        )
    assert SYNTHETIC_GH_TOKEN not in str(exc_err.value)
    assert exc_err.value.__cause__ is None

    class _NonStringProvider:
        def get_secret(self, name: str) -> Any:
            del name
            return SYNTHETIC_GH_TOKEN.encode("utf-8")

    broker_bytes = EnvCredentialBroker(cfg, secret_provider=_NonStringProvider())
    with pytest.raises(CredentialResolutionError) as exc_bytes:
        await broker_bytes.resolve_authorized_headers(
            _req(),
            Decision(action=Action.ALLOW, rule_id="allow-gh"),
        )
    assert SYNTHETIC_GH_TOKEN not in str(exc_bytes.value)
    assert "non-string" in str(exc_bytes.value)


# ---------------------------------------------------------------------------
# Authorization bypass & zero-lookup guarantee for denied/dry-run calls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("action", "approval"),
    [
        (Action.DENY, None),
        (Action.DENY, ApprovalOutcome.APPROVED),
        (Action.DRY_RUN, None),
        (Action.DRY_RUN, ApprovalOutcome.APPROVED),
        (Action.REQUIRE_APPROVAL, None),
        (Action.REQUIRE_APPROVAL, ApprovalOutcome.DENIED),
        (Action.REQUIRE_APPROVAL, ApprovalOutcome.TIMEOUT),
    ],
)
async def test_unauthorized_calls_never_invoke_secret_provider(
    action: Action,
    approval: ApprovalOutcome | None,
) -> None:
    lookups = 0

    def _spy_provider(name: str) -> str | None:
        nonlocal lookups
        lookups += 1
        return SYNTHETIC_GH_TOKEN if name == "GITHUB_TOKEN" else None

    broker = EnvCredentialBroker.from_yaml(
        """
        version: "1"
        scopes:
          - id: github-api
            tools: ["github_*"]
            headers:
              - name: Authorization
                env_var: GITHUB_TOKEN
                prefix: "Bearer "
        """,
        secret_provider=_spy_provider,
        require_decision=True,
    )

    with pytest.raises(CredentialAuthorizationError):
        await broker.resolve_authorized_headers(
            _req(),
            Decision(action=action, rule_id="r-1"),
            approval=approval,
        )

    assert lookups == 0


# ---------------------------------------------------------------------------
# Tool-name injection & logging isolation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hostile_tool",
    [
        "../github_list",
        "github_list\x00",
        "github_list\n",
        "github/list",
        "ｇｉｔｈｕｂ_list",
        "github list",
    ],
)
async def test_hostile_tool_names_fail_closed_before_credential_lookup(
    hostile_tool: str,
) -> None:
    lookups = 0

    def _spy_provider(name: str) -> str | None:
        nonlocal lookups
        lookups += 1
        return SYNTHETIC_GH_TOKEN

    broker = EnvCredentialBroker.from_yaml(
        """
        version: "1"
        scopes:
          - id: catch-all
            tools: ["*"]
            headers:
              - name: Authorization
                env_var: GITHUB_TOKEN
        """,
        secret_provider=_spy_provider,
    )

    with pytest.raises(CredentialResolutionError, match="unsafe tool name"):
        await broker.resolve_authorized_headers(
            _req(hostile_tool),
            Decision(action=Action.ALLOW, rule_id="allow-any"),
        )

    assert lookups == 0


async def test_logging_broker_and_headers_never_emits_secrets(
    caplog: pytest.LogCaptureFixture,
) -> None:
    broker = EnvCredentialBroker.from_yaml(
        """
        version: "1"
        scopes:
          - id: github-api
            tools: ["github_*"]
            headers:
              - name: Authorization
                env_var: GITHUB_TOKEN
                prefix: "Bearer "
        """,
        env={"GITHUB_TOKEN": SYNTHETIC_GH_TOKEN},
    )
    headers = await broker.resolve_authorized_headers(
        _req(),
        Decision(action=Action.ALLOW, rule_id="allow-gh"),
    )

    logger = logging.getLogger("agentgate.test.broker")
    with caplog.at_level(logging.INFO, logger="agentgate.test.broker"):
        logger.info("broker=%r headers=%s headers_repr=%r", broker, headers, headers)

    assert SYNTHETIC_GH_TOKEN not in caplog.text
    assert "[REDACTED]" in caplog.text
