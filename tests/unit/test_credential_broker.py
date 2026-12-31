"""Unit tests for the scoped credential broker configuration and EnvCredentialBroker."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from agentgate.approval import ApprovalOutcome, ApprovalResult
from agentgate.broker import (
    BrokerConfigError,
    CredentialAuthorizationError,
    CredentialBroker,
    CredentialConfig,
    CredentialResolutionError,
    CredentialScope,
    EnvCredentialBroker,
    HeaderBinding,
    SecretHeaders,
    load_broker_config,
    parse_broker_config_yaml,
)
from agentgate.types import Action, Decision, ToolRequest

SAMPLE_BROKER_YAML = """
version: "1"
default_behavior: deny

scopes:
  - id: public-readonly
    description: "Unauthenticated public documentation endpoints."
    tools: ["public_docs_*"]
    headers: []

  - id: github-api
    description: "Scoped GitHub REST API credentials."
    tools: ["github_*"]
    headers:
      - name: Authorization
        env_var: GITHUB_API_TOKEN
        prefix: "Bearer "
        required: true
      - name: X-GitHub-Api-Version
        env_var: GITHUB_API_VERSION
        required: false

  - id: aws-readonly
    tools: ["aws_s3_list*", "aws_ec2_describe*"]
    headers:
      - name: X-AWS-Session-Token
        env_var: AWS_SESSION_TOKEN
        required: true
"""


def _make_request(tool_name: str = "github_list_repos") -> ToolRequest:
    return ToolRequest(
        tool_name=tool_name,
        arguments={"org": "agentgate"},
        session_id="sess-001",
        agent_id="agent-001",
    )


class _SyncSecretProvider:
    def __init__(self, values: dict[str, str]) -> None:
        self._values = values

    def get_secret(self, name: str) -> str | None:
        return self._values.get(name)


class _AsyncSecretProvider:
    def __init__(self, values: dict[str, str]) -> None:
        self._values = values

    async def get_secret(self, name: str) -> str | None:
        return self._values.get(name)


# ---------------------------------------------------------------------------
# Configuration schema & YAML loader
# ---------------------------------------------------------------------------


def test_parse_broker_config_yaml_and_load_from_file(tmp_path: Path) -> None:
    cfg = parse_broker_config_yaml(SAMPLE_BROKER_YAML)
    assert cfg.version == "1"
    assert cfg.default_behavior == "deny"
    assert len(cfg.scopes) == 3
    assert cfg.scopes[1].id == "github-api"
    assert cfg.scopes[1].matches_tool("github_list_repos") is True
    assert cfg.scopes[1].matches_tool("aws_s3_list_buckets") is False

    yaml_path = tmp_path / "credentials.yaml"
    yaml_path.write_text(SAMPLE_BROKER_YAML, encoding="utf-8")
    loaded = load_broker_config(yaml_path)
    assert loaded == cfg


def test_yaml_loader_rejects_empty_non_mapping_multi_doc_and_duplicates() -> None:
    with pytest.raises(BrokerConfigError, match="non-empty"):
        parse_broker_config_yaml("   \n")

    with pytest.raises(BrokerConfigError, match="non-empty"):
        parse_broker_config_yaml(123)  # type: ignore[arg-type]

    with pytest.raises(BrokerConfigError, match="single YAML"):
        parse_broker_config_yaml("version: '1'\n---\nversion: '1'\n")

    with pytest.raises(BrokerConfigError, match="key-value mapping"):
        parse_broker_config_yaml("- item1\n- item2\n")

    with pytest.raises(BrokerConfigError, match="Duplicate YAML key"):
        parse_broker_config_yaml(
            """
            version: "1"
            version: "1"
            scopes: []
            """
        )

    with pytest.raises(BrokerConfigError, match="Duplicate YAML key"):
        parse_broker_config_yaml(
            """
            version: "1"
            scopes:
              - id: dup
                tools: ["a_*"]
                headers:
                  - name: Authorization
                    name: X-Other
                    env_var: MY_TOKEN
            """
        )

    with pytest.raises(BrokerConfigError, match="Failed to parse"):
        parse_broker_config_yaml("version: [unclosed")


def test_load_broker_config_missing_and_invalid_utf8(tmp_path: Path) -> None:
    with pytest.raises(BrokerConfigError, match="Unable to read"):
        load_broker_config(tmp_path / "does-not-exist.yaml")

    bad_utf8 = tmp_path / "bad.yaml"
    bad_utf8.write_bytes(b"\xff\xfe\x00invalid")
    with pytest.raises(BrokerConfigError, match="UTF-8"):
        load_broker_config(bad_utf8)


def test_schema_validation_rejects_bad_headers_env_vars_globs_and_duplicates() -> None:
    with pytest.raises(ValidationError):
        HeaderBinding(name="Bad Header", env_var="TOKEN")

    for forbidden in ("Host", "host", "Transfer-Encoding", "Content-Length", "Connection"):
        with pytest.raises(ValidationError):
            HeaderBinding(name=forbidden, env_var="TOKEN")

    for bad_env in ("", "123_BAD", "BAD-VAR", "BAD=VAL", "HAS SPACE"):
        with pytest.raises(ValidationError):
            HeaderBinding(name="Authorization", env_var=bad_env)

    with pytest.raises(ValidationError):
        HeaderBinding(name="Authorization", env_var="TOKEN", prefix="x" * 65)

    with pytest.raises(ValidationError):
        HeaderBinding(name="Authorization", env_var="TOKEN", prefix="Bearer \r\n")

    with pytest.raises(ValidationError):
        HeaderBinding(name="Authorization", env_var="TOKEN", prefix="Béarer ")

    with pytest.raises(ValidationError):
        HeaderBinding.model_validate({"name": "Authorization", "env_var": "TOKEN", "value": "raw"})

    with pytest.raises(ValidationError):
        CredentialScope(id="-bad-id", tools=("a_*",))

    with pytest.raises(ValidationError):
        CredentialScope(id="empty-tools", tools=())

    with pytest.raises(ValidationError):
        CredentialScope(id="bad-glob", tools=("../escape*",))

    with pytest.raises(ValidationError):
        CredentialScope(
            id="dup-headers",
            tools=("a_*",),
            headers=(
                HeaderBinding(name="Authorization", env_var="TOK_A"),
                HeaderBinding(name="authorization", env_var="TOK_B"),
            ),
        )

    with pytest.raises(ValidationError):
        CredentialScope(id="bad-desc", tools=("a_*",), description="line1\nline2")

    with pytest.raises(ValidationError):
        CredentialScope(id="long-desc", tools=("a_*",), description="x" * 513)

    with pytest.raises(ValidationError):
        CredentialConfig(
            scopes=(
                CredentialScope(id="same", tools=("a_*",)),
                CredentialScope(id="same", tools=("b_*",)),
            )
        )


# ---------------------------------------------------------------------------
# EnvCredentialBroker resolution & protocol conformance
# ---------------------------------------------------------------------------


async def test_env_credential_broker_conforms_to_protocol_and_resolves_scopes() -> None:
    fake_token = "ghp_" + "syntheticTestTokenValue00000001"
    broker_impl = EnvCredentialBroker.from_yaml(
        SAMPLE_BROKER_YAML,
        env={"GITHUB_API_TOKEN": fake_token, "GITHUB_API_VERSION": "2022-11-28"},
    )
    broker: CredentialBroker = broker_impl

    headers = await broker.resolve_headers(_make_request("github_list_repos"))
    assert isinstance(headers, SecretHeaders)
    assert isinstance(headers, dict)
    assert headers["Authorization"] == f"Bearer {fake_token}"
    assert headers["X-GitHub-Api-Version"] == "2022-11-28"

    # Optional header omitted cleanly when absent or whitespace-only.
    broker_no_opt = EnvCredentialBroker.from_yaml(
        SAMPLE_BROKER_YAML,
        env={"GITHUB_API_TOKEN": fake_token, "GITHUB_API_VERSION": "   "},
    )
    headers_no_opt = await broker_no_opt.resolve_headers(_make_request("github_list_repos"))
    assert headers_no_opt == {"Authorization": f"Bearer {fake_token}"}

    # Explicitly unauthenticated scope returns empty headers.
    public_headers = await broker_impl.resolve_headers(_make_request("public_docs_get"))
    assert public_headers == {}


async def test_env_credential_broker_reads_os_environ_and_from_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_aws_session = "synthetic-aws-session-tok-12345"
    monkeypatch.setenv("AWS_SESSION_TOKEN", fake_aws_session)
    yaml_path = tmp_path / "creds.yaml"
    yaml_path.write_text(SAMPLE_BROKER_YAML, encoding="utf-8")

    broker = EnvCredentialBroker.from_file(yaml_path)
    assert broker.config.version == "1"
    assert broker.require_decision is False

    headers = await broker.resolve_headers(_make_request("aws_s3_list_buckets"))
    assert headers["X-AWS-Session-Token"] == fake_aws_session


async def test_first_matching_scope_wins_and_unmatched_behavior() -> None:
    yaml_doc = """
    version: "1"
    default_behavior: deny
    scopes:
      - id: s3-public
        tools: ["aws_s3_public_*"]
        headers: []
      - id: s3-private
        tools: ["aws_s3_*"]
        headers:
          - name: X-AWS-Token
            env_var: AWS_PRIVATE_TOKEN
            required: true
    """
    broker = EnvCredentialBroker.from_yaml(yaml_doc, env={"AWS_PRIVATE_TOKEN": "synth-priv"})
    assert await broker.resolve_headers(_make_request("aws_s3_public_read")) == {}
    assert await broker.resolve_headers(_make_request("aws_s3_get_object")) == {
        "X-AWS-Token": "synth-priv"
    }

    with pytest.raises(CredentialResolutionError, match="No credential scope"):
        await broker.resolve_headers(_make_request("unmatched_tool"))

    empty_default_broker = EnvCredentialBroker.from_yaml(
        """
        version: "1"
        default_behavior: empty
        scopes: []
        """
    )
    assert await empty_default_broker.resolve_headers(_make_request("unmatched_tool")) == {}


async def test_missing_or_blank_required_credential_fails_closed() -> None:
    broker_missing = EnvCredentialBroker.from_yaml(SAMPLE_BROKER_YAML, env={})
    with pytest.raises(CredentialResolutionError, match="GITHUB_API_TOKEN"):
        await broker_missing.resolve_headers(_make_request("github_list_repos"))

    broker_blank = EnvCredentialBroker.from_yaml(
        SAMPLE_BROKER_YAML,
        env={"GITHUB_API_TOKEN": "   \t  "},
    )
    with pytest.raises(CredentialResolutionError, match="GITHUB_API_TOKEN"):
        await broker_blank.resolve_headers(_make_request("github_list_repos"))


async def test_pluggable_secret_providers_sync_async_and_callable() -> None:
    fake_tok = "synth-provider-token-98765"
    cfg = parse_broker_config_yaml(SAMPLE_BROKER_YAML)

    b_sync = EnvCredentialBroker(
        cfg, secret_provider=_SyncSecretProvider({"GITHUB_API_TOKEN": fake_tok})
    )
    assert (await b_sync.resolve_headers(_make_request()))["Authorization"] == f"Bearer {fake_tok}"

    b_async = EnvCredentialBroker(
        cfg,
        secret_provider=_AsyncSecretProvider({"GITHUB_API_TOKEN": fake_tok}),
    )
    assert (await b_async.resolve_headers(_make_request()))["Authorization"] == f"Bearer {fake_tok}"

    b_sync_fn = EnvCredentialBroker(
        cfg,
        secret_provider=lambda key: fake_tok if key == "GITHUB_API_TOKEN" else None,
    )
    assert (await b_sync_fn.resolve_headers(_make_request()))[
        "Authorization"
    ] == f"Bearer {fake_tok}"

    async def _async_lookup(key: str) -> str | None:
        return fake_tok if key == "GITHUB_API_TOKEN" else None

    b_async_fn = EnvCredentialBroker(cfg, secret_provider=_async_lookup)
    assert (await b_async_fn.resolve_headers(_make_request()))[
        "Authorization"
    ] == f"Bearer {fake_tok}"

    with pytest.raises(TypeError, match="CredentialConfig"):
        EnvCredentialBroker("not-a-config")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="at most one"):
        EnvCredentialBroker(cfg, env={}, secret_provider=lambda _: None)


# ---------------------------------------------------------------------------
# Authorization enforcement
# ---------------------------------------------------------------------------


async def test_authorization_enforcement_across_all_decision_actions() -> None:
    fake_tok = "synth-auth-check-token"
    broker = EnvCredentialBroker.from_yaml(
        SAMPLE_BROKER_YAML,
        env={"GITHUB_API_TOKEN": fake_tok},
        require_decision=True,
    )
    req = _make_request("github_list_repos")

    # Missing decision fails closed when require_decision=True.
    with pytest.raises(CredentialAuthorizationError, match="decision is required"):
        await broker.resolve_headers(req)

    # ALLOW succeeds.
    allow_headers = await broker.resolve_authorized_headers(
        req,
        Decision(action=Action.ALLOW, rule_id="allow-gh"),
    )
    assert allow_headers["Authorization"] == f"Bearer {fake_tok}"

    # REQUIRE_APPROVAL requires explicit APPROVED outcome or ApprovalResult.
    req_approval = Decision(action=Action.REQUIRE_APPROVAL, rule_id="approve-gh")
    with pytest.raises(CredentialAuthorizationError, match="not been approved"):
        await broker.resolve_authorized_headers(req, req_approval)
    with pytest.raises(CredentialAuthorizationError, match="not been approved"):
        await broker.resolve_authorized_headers(req, req_approval, approval=ApprovalOutcome.DENIED)
    with pytest.raises(CredentialAuthorizationError, match="not been approved"):
        await broker.resolve_authorized_headers(req, req_approval, approval=ApprovalOutcome.TIMEOUT)
    with pytest.raises(CredentialAuthorizationError, match="not been approved"):
        await broker.resolve_authorized_headers(
            req,
            req_approval,
            approval=ApprovalResult(outcome=ApprovalOutcome.DENIED, approver="alice"),
        )

    approved_1 = await broker.resolve_authorized_headers(
        req,
        req_approval,
        approval=ApprovalOutcome.APPROVED,
    )
    assert approved_1["Authorization"] == f"Bearer {fake_tok}"

    approved_2 = await broker.resolve_authorized_headers(
        req,
        req_approval,
        approval=ApprovalResult(outcome=ApprovalOutcome.APPROVED, approver="alice"),
    )
    assert approved_2["Authorization"] == f"Bearer {fake_tok}"

    # DENY and DRY_RUN always fail closed even with APPROVED passed.
    with pytest.raises(CredentialAuthorizationError, match="does not authorize"):
        await broker.resolve_authorized_headers(
            req,
            Decision(action=Action.DENY, rule_id="deny-gh"),
            approval=ApprovalOutcome.APPROVED,
        )
    with pytest.raises(CredentialAuthorizationError, match="dry_run"):
        await broker.resolve_authorized_headers(
            req,
            Decision(action=Action.DRY_RUN, rule_id="dry-run-gh"),
            approval=ApprovalOutcome.APPROVED,
        )


async def test_optional_decision_mode_still_enforces_explicit_denial_and_invalid_types() -> None:
    broker = EnvCredentialBroker.from_yaml(
        SAMPLE_BROKER_YAML,
        env={"GITHUB_API_TOKEN": "synth-tok"},
    )
    req = _make_request("github_list_repos")

    with pytest.raises(CredentialAuthorizationError, match="not granted"):
        await broker.resolve_headers(req, approval=ApprovalOutcome.DENIED)

    with pytest.raises(CredentialAuthorizationError, match="invalid approval"):
        await broker.resolve_headers(req, approval="approved")  # type: ignore[arg-type]

    with pytest.raises(CredentialAuthorizationError, match="invalid policy decision"):
        await broker.resolve_headers(req, decision="allow")  # type: ignore[arg-type]

    with pytest.raises(CredentialResolutionError, match="ToolRequest"):
        await broker.resolve_headers("not-a-request")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# SecretHeaders & broker representation safety
# ---------------------------------------------------------------------------


async def test_secret_headers_and_broker_repr_never_expose_secret_values() -> None:
    secret_val = "ghp_" + "SyntheticNeverLeakValue1234567890"
    broker = EnvCredentialBroker.from_yaml(
        SAMPLE_BROKER_YAML,
        env={"GITHUB_API_TOKEN": secret_val},
    )
    request = _make_request("github_list_repos")
    decision = Decision(action=Action.ALLOW, rule_id="allow-gh")
    headers = await broker.resolve_authorized_headers(request, decision)

    copied = headers.copy()
    merged_right = headers | {"X-Extra": "extra-val"}
    merged_left = {"X-Extra": "extra-val"} | headers

    assert isinstance(copied, SecretHeaders)
    assert isinstance(merged_right, SecretHeaders)
    assert isinstance(merged_left, SecretHeaders)
    assert headers.__or__(123) is NotImplemented  # type: ignore[operator]
    assert headers.__ror__(123) is NotImplemented  # type: ignore[operator]

    for obj in (broker, headers, copied, merged_right, merged_left, request, decision):
        assert secret_val not in repr(obj)
        assert secret_val not in str(obj)
        assert secret_val not in f"{obj}"

    assert "[REDACTED]" in repr(headers)
    assert "Authorization" in repr(headers)
