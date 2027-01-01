"""End-to-end deterministic, fail-closed AgentGate tool execution pipeline.

This module wires together AgentGate's independent security controls without
embedding any MCP transport framing (which stays strictly in
:mod:`agentgate.proxy`):

1. Strict validation of untrusted tool calls into :class:`~agentgate.types.ToolRequest`.
2. Deterministic policy evaluation via :class:`~agentgate.policy.PolicyEvaluator`.
3. Human-in-the-loop approval via :class:`~agentgate.approval.ApprovalProvider`
   for ``require_approval`` decisions (fail-closed on ``DENIED`` / ``TIMEOUT``).
4. Deterministic simulated responses for ``dry_run`` decisions (no upstream call,
   no credential resolution).
5. Scoped credential resolution via :class:`~agentgate.broker.CredentialBroker`
   exclusively for authorized executions.
6. Durable, hash-chained audit logging via :class:`~agentgate.audit.AuditLogger`
   **before** any upstream side effect occurs (audit failures fail closed and
   prevent upstream execution).
7. Output and error scrubbing via :class:`~agentgate.sanitizer.OutputSanitizer`
   before returning data to the AI agent.
"""

from __future__ import annotations

import asyncio
import base64
import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Protocol, runtime_checkable
from urllib.parse import quote

import mcp.types as mcp_types
from pydantic import ValidationError

from agentgate.approval import (
    DEFAULT_APPROVAL_TIMEOUT_SECONDS,
    ApprovalOutcome,
    ApprovalProvider,
    ApprovalResult,
)
from agentgate.audit import (
    GENESIS_HASH,
    AuditLogger,
    AuditRecord,
    AuditSerializationError,
    JsonlAuditLogger,
    build_args_preview,
    build_audit_record,
)
from agentgate.broker import CredentialBroker, SecretHeaders
from agentgate.policy import FailClosedPolicyEngine, PolicyEvaluator
from agentgate.sanitizer import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TRUNCATION_NOTICE,
    SAFE_ERROR_MESSAGE,
    SAFE_FALLBACK_MESSAGE,
    DefaultOutputSanitizer,
    OutputSanitizer,
    sanitize_error_message,
)
from agentgate.types import Action, Decision, ToolRequest

_MAX_AUDIT_FALLBACK_ID_CHARS: Final = 128
_CREDENTIAL_REDACTION_TAG: Final = "[REDACTED:credential]"
_MIN_CREDENTIAL_LITERAL_CHARS: Final = 4
_MAX_STRUCTURED_SCRUB_DEPTH: Final = 128


@runtime_checkable
class UpstreamToolExecutor(Protocol):
    """Minimal transport-agnostic interface for invoking an upstream MCP tool."""

    async def call_tool(
        self,
        request: ToolRequest,
        *,
        headers: Mapping[str, str],
    ) -> mcp_types.CallToolResult:
        """Forward an authorized tool call to the upstream MCP server."""
        ...


@runtime_checkable
class UpstreamToolLister(Protocol):
    """Optional interface for discovering tools exposed by an upstream MCP server."""

    async def list_tools(
        self,
        *,
        params: mcp_types.PaginatedRequestParams | None = None,
    ) -> mcp_types.ListToolsResult:
        """List available tools from the upstream MCP server."""
        ...


@dataclass(frozen=True, slots=True)
class PipelineResult:
    """Outcome of executing a single untrusted tool call through AgentGate."""

    result: mcp_types.CallToolResult
    decision: Decision
    audit_record: AuditRecord | None = None
    approval_result: ApprovalResult | None = None
    dry_run: bool = False


def _text_result(text: str, *, is_error: bool) -> mcp_types.CallToolResult:
    return mcp_types.CallToolResult(
        content=[mcp_types.TextContent(type="text", text=text)],
        is_error=is_error,
    )


def _fallback_identifier(raw: Any, default: str) -> str:
    if isinstance(raw, str):
        cleaned = raw.strip()
        if cleaned:
            return cleaned[:_MAX_AUDIT_FALLBACK_ID_CHARS]
    return default


def _is_valid_timeout(value: object) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, int | float)
        and math.isfinite(value)
        and value > 0.0
    )


def _utf8_byte_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _extract_credential_literals(headers: Mapping[str, str]) -> tuple[str, ...]:
    """Extract exact and normalized credential values for execution-local redaction."""
    candidates: set[str] = set()
    for raw_value in headers.values():
        if not isinstance(raw_value, str):
            continue
        stripped = raw_value.strip()
        if not stripped:
            continue
        candidates.add(stripped)
        if raw_value != stripped:
            candidates.add(raw_value)
        parts = stripped.split(None, 1)
        if len(parts) == 2:
            bare = parts[1].strip()
            if len(bare) >= _MIN_CREDENTIAL_LITERAL_CHARS:
                candidates.add(bare)

    expanded: set[str] = set(candidates)
    for item in candidates:
        quoted = quote(item, safe="")
        if quoted != item and len(quoted) >= _MIN_CREDENTIAL_LITERAL_CHARS:
            expanded.add(quoted)

    # Longest-first avoids partial redactions leaving prefix/suffix fragments behind.
    return tuple(sorted(expanded, key=len, reverse=True))


def _scrub_credential_literals(text: str, literals: tuple[str, ...]) -> str:
    if not literals or not text:
        return text
    result = text
    for literal in literals:
        if literal in result:
            result = result.replace(literal, _CREDENTIAL_REDACTION_TAG)
    return result


def _scrub_structured_literals(
    value: Any,
    literals: tuple[str, ...],
    *,
    depth: int = 0,
) -> Any:
    if not literals or depth > _MAX_STRUCTURED_SCRUB_DEPTH:
        return value
    if isinstance(value, str):
        return _scrub_credential_literals(value, literals)
    if isinstance(value, Mapping):
        return {
            (
                _scrub_credential_literals(k, literals) if isinstance(k, str) else k
            ): _scrub_structured_literals(v, literals, depth=depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_scrub_structured_literals(item, literals, depth=depth + 1) for item in value]
    if isinstance(value, tuple):
        return [_scrub_structured_literals(item, literals, depth=depth + 1) for item in value]
    return value


def _truncate_utf8_prefix(text: str, max_bytes: int, notice: str) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    notice_bytes = notice.encode("utf-8")
    budget = max(0, max_bytes - len(notice_bytes))
    sliced = encoded[:budget]
    while sliced:
        try:
            return sliced.decode("utf-8") + notice
        except UnicodeDecodeError:
            sliced = sliced[:-1]
    # Budget smaller than notice; return valid UTF-8 slice of notice itself.
    notice_slice = notice_bytes[:max_bytes]
    while notice_slice:
        try:
            return notice_slice.decode("utf-8")
        except UnicodeDecodeError:
            notice_slice = notice_slice[:-1]
    return ""


class AgentGatePipeline:
    """Deterministic, fail-closed request pipeline wiring all AgentGate security controls."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEvaluator | None = None,
        upstream: UpstreamToolExecutor,
        audit_logger: JsonlAuditLogger | AuditLogger,
        sanitizer: OutputSanitizer | DefaultOutputSanitizer | None = None,
        approval_provider: ApprovalProvider | None = None,
        credential_broker: CredentialBroker | None = None,
        approval_timeout_seconds: float = DEFAULT_APPROVAL_TIMEOUT_SECONDS,
    ) -> None:
        if not _is_valid_timeout(approval_timeout_seconds):
            raise ValueError("approval_timeout_seconds must be a finite positive number")
        self._policy_engine: PolicyEvaluator = (
            policy_engine if policy_engine is not None else FailClosedPolicyEngine()
        )
        self._upstream = upstream
        self._audit_logger = audit_logger
        self._sanitizer: OutputSanitizer = (
            sanitizer if sanitizer is not None else DefaultOutputSanitizer()
        )
        self._approval_provider = approval_provider
        self._credential_broker = credential_broker
        self._approval_timeout_seconds = float(approval_timeout_seconds)
        # Fallback chain tracking only used for plain AuditLogger protocols lacking .record().
        self._fallback_audit_lock = asyncio.Lock()
        self._fallback_prev_hash = GENESIS_HASH

    @property
    def approval_timeout_seconds(self) -> float:
        """Configured human-in-the-loop approval timeout in seconds."""
        return self._approval_timeout_seconds

    async def list_tools(
        self,
        *,
        params: mcp_types.PaginatedRequestParams | None = None,
    ) -> mcp_types.ListToolsResult:
        """Forward ``tools/list`` (preserving pagination) without injecting credentials."""
        if not isinstance(self._upstream, UpstreamToolLister):
            return mcp_types.ListToolsResult(tools=[])
        try:
            result = await self._upstream.list_tools(params=params)
        except Exception as exc:
            safe_err = self._sanitize_error(exc)
            raise RuntimeError(f"Upstream tool listing failed: {safe_err}") from None
        if not isinstance(result, mcp_types.ListToolsResult):
            raise RuntimeError("Upstream tool listing returned an invalid response.")
        return result

    async def handle_tool_call(
        self,
        *,
        tool_name: Any,
        arguments: Any,
        session_id: str,
        agent_id: str,
    ) -> mcp_types.CallToolResult:
        """Transport-facing handler conforming to ``ToolCallHandler``."""
        outcome = await self.execute_raw(
            tool_name=tool_name,
            arguments=arguments,
            session_id=session_id,
            agent_id=agent_id,
        )
        return outcome.result

    async def execute_raw(
        self,
        *,
        tool_name: Any,
        arguments: Any,
        session_id: Any,
        agent_id: Any,
    ) -> PipelineResult:
        """Validate untrusted raw MCP tool call fields into ``ToolRequest`` and execute."""
        validation_error: str | None = None
        normalized_args: dict[str, Any] = {}

        if not isinstance(tool_name, str) or not tool_name.strip():
            validation_error = "Invalid tool_name: must be a non-empty string."
        elif not isinstance(session_id, str) or not session_id.strip():
            validation_error = "Invalid session_id: must be a non-empty string."
        elif not isinstance(agent_id, str) or not agent_id.strip():
            validation_error = "Invalid agent_id: must be a non-empty string."
        elif arguments is None:
            normalized_args = {}
        elif not isinstance(arguments, dict):
            validation_error = "Invalid arguments: must be a JSON object mapping."
        elif any(not isinstance(key, str) for key in arguments):
            validation_error = "Invalid arguments: all argument keys must be strings."
        else:
            normalized_args = dict(arguments)

        if validation_error is None:
            try:
                request = ToolRequest.model_validate(
                    {
                        "tool_name": tool_name,
                        "arguments": normalized_args,
                        "session_id": session_id,
                        "agent_id": agent_id,
                    }
                )
            except ValidationError:
                validation_error = "Invalid tool request payload (fail-closed)."

        if validation_error is not None:
            return await self._deny_invalid_request(
                raw_tool_name=tool_name,
                raw_session_id=session_id,
                raw_agent_id=agent_id,
                reason=validation_error,
            )

        return await self.execute(request)

    async def execute(self, request: ToolRequest) -> PipelineResult:
        """Run the full fail-closed pipeline for a validated :class:`ToolRequest`."""
        if not isinstance(request, ToolRequest):
            return await self._deny_invalid_request(
                raw_tool_name=None,
                raw_session_id=None,
                raw_agent_id=None,
                reason="Invalid request object (fail-closed).",
            )

        decision = self._evaluate_policy(request)

        if decision.action is Action.DENY:
            return await self._handle_deny(request, decision)

        if decision.action is Action.DRY_RUN:
            return await self._handle_dry_run(request, decision)

        approval_result: ApprovalResult | None = None
        approver: str | None = None

        if decision.action is Action.REQUIRE_APPROVAL:
            approval_result = await self._request_approval(request, decision)
            if approval_result.outcome is not ApprovalOutcome.APPROVED:
                deny_reason = self._format_approval_denial_reason(approval_result)
                denied_decision = Decision(
                    action=Action.DENY,
                    rule_id=decision.rule_id,
                    reason=deny_reason,
                )
                audit_record = await self._write_audit_safe(
                    request,
                    denied_decision,
                    approver=approval_result.approver,
                    allow_fallback_args_on_serialization_error=True,
                )
                return PipelineResult(
                    result=_text_result(
                        f"Denied: {self._sanitize_text_safe(deny_reason)}",
                        is_error=True,
                    ),
                    decision=denied_decision,
                    audit_record=audit_record,
                    approval_result=approval_result,
                )
            approver = approval_result.approver
        elif decision.action is not Action.ALLOW:
            # Defensive fail-closed branch for any unknown Action variant.
            fallback_deny = Decision(
                action=Action.DENY,
                rule_id=decision.rule_id,
                reason="Unsupported policy action (fail-closed).",
            )
            return await self._handle_deny(request, fallback_deny)

        # Resolve scoped credentials ONLY after authorization succeeded.
        headers, cred_error = await self._resolve_credentials(
            request,
            decision,
            approval=approval_result,
        )
        if cred_error is not None:
            denied_decision = Decision(
                action=Action.DENY,
                rule_id=decision.rule_id,
                reason=cred_error,
            )
            audit_record = await self._write_audit_safe(
                request,
                denied_decision,
                approver=approver,
                allow_fallback_args_on_serialization_error=True,
            )
            return PipelineResult(
                result=_text_result(f"Denied: {cred_error}", is_error=True),
                decision=denied_decision,
                audit_record=audit_record,
                approval_result=approval_result,
            )

        # Persist the tamper-evident audit record BEFORE any upstream side effect.
        # If auditing fails, abort immediately so unauditable calls never execute.
        audit_record = await self._write_audit_safe(
            request,
            decision,
            approver=approver,
            allow_fallback_args_on_serialization_error=False,
        )
        if audit_record is None:
            denied_decision = Decision(
                action=Action.DENY,
                rule_id=decision.rule_id,
                reason="Audit logging failed; request denied (fail-closed).",
            )
            return PipelineResult(
                result=_text_result(
                    "Denied: audit logging failed (fail-closed).",
                    is_error=True,
                ),
                decision=denied_decision,
                audit_record=None,
                approval_result=approval_result,
            )

        # Extract execution-local credential literals for guaranteed redaction of
        # any echoed secret values regardless of regex/entropy heuristics.
        credential_literals = _extract_credential_literals(headers)

        # Execute upstream tool call with scoped credentials.
        try:
            upstream_result = await self._upstream.call_tool(request, headers=headers)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            safe_error = self._sanitize_error(exc, credential_literals=credential_literals)
            return PipelineResult(
                result=_text_result(safe_error, is_error=True),
                decision=decision,
                audit_record=audit_record,
                approval_result=approval_result,
            )

        if not isinstance(upstream_result, mcp_types.CallToolResult):
            return PipelineResult(
                result=_text_result(SAFE_ERROR_MESSAGE, is_error=True),
                decision=decision,
                audit_record=audit_record,
                approval_result=approval_result,
            )

        sanitized_result = self._sanitize_call_tool_result(
            upstream_result,
            credential_literals=credential_literals,
        )
        return PipelineResult(
            result=sanitized_result,
            decision=decision,
            audit_record=audit_record,
            approval_result=approval_result,
        )

    async def _deny_invalid_request(
        self,
        *,
        raw_tool_name: Any,
        raw_session_id: Any,
        raw_agent_id: Any,
        reason: str,
    ) -> PipelineResult:
        fallback_request = ToolRequest(
            tool_name=_fallback_identifier(raw_tool_name, "<invalid-tool>"),
            arguments={"_validation_error": reason},
            session_id=_fallback_identifier(raw_session_id, "<invalid-session>"),
            agent_id=_fallback_identifier(raw_agent_id, "<invalid-agent>"),
        )
        decision = Decision(action=Action.DENY, rule_id=None, reason=reason)
        audit_record = await self._write_audit_safe(
            fallback_request,
            decision,
            approver=None,
            allow_fallback_args_on_serialization_error=True,
        )
        return PipelineResult(
            result=_text_result(f"Denied: {self._sanitize_text_safe(reason)}", is_error=True),
            decision=decision,
            audit_record=audit_record,
        )

    def _evaluate_policy(self, request: ToolRequest) -> Decision:
        try:
            decision = self._policy_engine.evaluate(request)
        except Exception:
            return Decision(
                action=Action.DENY,
                rule_id=None,
                reason="Policy evaluation failed closed due to an internal error.",
            )
        if not isinstance(decision, Decision) or not isinstance(decision.action, Action):
            return Decision(
                action=Action.DENY,
                rule_id=None,
                reason="Policy engine returned an invalid decision (fail-closed).",
            )
        return decision

    async def _handle_deny(self, request: ToolRequest, decision: Decision) -> PipelineResult:
        audit_record = await self._write_audit_safe(
            request,
            decision,
            approver=None,
            allow_fallback_args_on_serialization_error=True,
        )
        safe_reason = self._sanitize_text_safe(decision.reason)
        return PipelineResult(
            result=_text_result(f"Denied: {safe_reason}", is_error=True),
            decision=decision,
            audit_record=audit_record,
        )

    async def _handle_dry_run(self, request: ToolRequest, decision: Decision) -> PipelineResult:
        audit_record = await self._write_audit_safe(
            request,
            decision,
            approver=None,
            allow_fallback_args_on_serialization_error=False,
        )
        if audit_record is None:
            denied_decision = Decision(
                action=Action.DENY,
                rule_id=decision.rule_id,
                reason="Audit logging failed; dry-run request denied (fail-closed).",
            )
            return PipelineResult(
                result=_text_result(
                    "Denied: audit logging failed (fail-closed).",
                    is_error=True,
                ),
                decision=denied_decision,
                audit_record=None,
                dry_run=False,
            )

        safe_args = self._redact_arguments_for_dry_run(request.arguments)
        payload: dict[str, Any] = {
            "dry_run": True,
            "simulated": True,
            "tool_name": request.tool_name,
            "rule_id": decision.rule_id,
            "reason": self._sanitize_text_safe(decision.reason),
            "arguments": safe_args,
        }
        serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        sanitized_text = self._sanitize_text_safe(serialized)
        structured_payload: dict[str, Any] | None = payload
        if isinstance(self._sanitizer, DefaultOutputSanitizer):
            sanitized_structured = self._sanitizer.sanitize_json(payload)
            structured_payload = (
                sanitized_structured if isinstance(sanitized_structured, dict) else None
            )

        result = mcp_types.CallToolResult(
            content=[mcp_types.TextContent(type="text", text=sanitized_text)],
            structured_content=structured_payload,
            is_error=False,
        )
        return PipelineResult(
            result=result,
            decision=decision,
            audit_record=audit_record,
            dry_run=True,
        )

    async def _request_approval(
        self,
        request: ToolRequest,
        decision: Decision,
    ) -> ApprovalResult:
        if self._approval_provider is None:
            return ApprovalResult(
                outcome=ApprovalOutcome.DENIED,
                approver=None,
                reason="Approval required but no approval provider is configured (fail-closed).",
            )

        try:
            request_result_fn = getattr(self._approval_provider, "request_approval_result", None)
            if callable(request_result_fn):
                raw_result = await request_result_fn(
                    request,
                    decision,
                    timeout_seconds=self._approval_timeout_seconds,
                )
                if isinstance(raw_result, ApprovalResult) and isinstance(
                    raw_result.outcome, ApprovalOutcome
                ):
                    return raw_result
                return ApprovalResult(
                    outcome=ApprovalOutcome.DENIED,
                    approver=None,
                    reason="Approval provider returned an invalid result (fail-closed).",
                )

            outcome = await self._approval_provider.request_approval(
                request,
                decision,
                timeout_seconds=self._approval_timeout_seconds,
            )
            if not isinstance(outcome, ApprovalOutcome):
                return ApprovalResult(
                    outcome=ApprovalOutcome.DENIED,
                    approver=None,
                    reason="Approval provider returned an invalid outcome (fail-closed).",
                )

            approver: str | None = None
            last_result = getattr(self._approval_provider, "last_result", None)
            if isinstance(last_result, ApprovalResult):
                approver = last_result.approver
            elif outcome is ApprovalOutcome.APPROVED:
                op_id = getattr(self._approval_provider, "operator_id", None)
                if isinstance(op_id, str) and op_id.strip():
                    approver = op_id

            reason_map = {
                ApprovalOutcome.APPROVED: "Approved by operator.",
                ApprovalOutcome.DENIED: "Approval denied by operator.",
                ApprovalOutcome.TIMEOUT: "Approval request timed out.",
            }
            return ApprovalResult(
                outcome=outcome,
                approver=approver,
                reason=reason_map[outcome],
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            return ApprovalResult(
                outcome=ApprovalOutcome.DENIED,
                approver=None,
                reason="Approval failed closed due to an internal error.",
            )

    @staticmethod
    def _format_approval_denial_reason(result: ApprovalResult) -> str:
        if result.outcome is ApprovalOutcome.TIMEOUT:
            return "Approval timed out; request denied."
        return result.reason or "Approval denied."

    async def _resolve_credentials(
        self,
        request: ToolRequest,
        decision: Decision,
        *,
        approval: ApprovalResult | None,
    ) -> tuple[SecretHeaders, str | None]:
        if self._credential_broker is None:
            return SecretHeaders(), None

        try:
            resolve_authorized = getattr(
                self._credential_broker, "resolve_authorized_headers", None
            )
            if callable(resolve_authorized):
                raw_headers = await resolve_authorized(request, decision, approval=approval)
            else:
                raw_headers = await self._credential_broker.resolve_headers(request)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            safe_err = self._sanitize_error(exc)
            return SecretHeaders(), f"Credential resolution failed: {safe_err}"

        if not isinstance(raw_headers, Mapping):
            return SecretHeaders(), "Credential broker returned an invalid header mapping."

        validated = SecretHeaders()
        for key, value in raw_headers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                return SecretHeaders(), "Credential broker returned non-string header entries."
            validated[key] = value
        return validated, None

    async def _write_audit(
        self,
        request: ToolRequest,
        decision: Decision,
        *,
        approver: str | None,
    ) -> AuditRecord:
        if isinstance(self._audit_logger, JsonlAuditLogger):
            return await self._audit_logger.arecord(request, decision, approver=approver)

        arecord_fn = getattr(self._audit_logger, "arecord", None)
        if callable(arecord_fn):
            rec = await arecord_fn(request, decision, approver=approver)
            if not isinstance(rec, AuditRecord):
                raise RuntimeError("audit logger returned a non-AuditRecord object")
            return rec

        record_fn = getattr(self._audit_logger, "record", None)
        if callable(record_fn):
            rec = await asyncio.to_thread(record_fn, request, decision, approver=approver)
            if not isinstance(rec, AuditRecord):
                raise RuntimeError("audit logger returned a non-AuditRecord object")
            return rec

        # Generic AuditLogger protocol (append-only).
        async with self._fallback_audit_lock:
            record = build_audit_record(
                request,
                decision,
                prev_hash=self._fallback_prev_hash,
                timestamp=datetime.now(UTC),
                approver=approver,
            )
            self._audit_logger.append(record)
            self._fallback_prev_hash = record.record_hash
            return record

    async def _write_audit_safe(
        self,
        request: ToolRequest,
        decision: Decision,
        *,
        approver: str | None,
        allow_fallback_args_on_serialization_error: bool,
    ) -> AuditRecord | None:
        try:
            return await self._write_audit(request, decision, approver=approver)
        except AuditSerializationError:
            if not allow_fallback_args_on_serialization_error:
                return None
            fallback_request = ToolRequest(
                tool_name=request.tool_name,
                arguments={"_audit_error": "unserializable_arguments"},
                session_id=request.session_id,
                agent_id=request.agent_id,
            )
            try:
                return await self._write_audit(fallback_request, decision, approver=approver)
            except Exception:
                return None
        except Exception:
            return None

    def _max_output_bytes(self) -> int:
        if isinstance(self._sanitizer, DefaultOutputSanitizer):
            return self._sanitizer.config.max_output_bytes
        return DEFAULT_MAX_OUTPUT_BYTES

    def _effective_scan_bytes(self) -> int:
        if isinstance(self._sanitizer, DefaultOutputSanitizer):
            return self._sanitizer.config.effective_scan_bytes
        return DEFAULT_MAX_OUTPUT_BYTES

    def _truncation_notice(self) -> str:
        if isinstance(self._sanitizer, DefaultOutputSanitizer):
            return self._sanitizer.config.truncation_notice
        return DEFAULT_TRUNCATION_NOTICE

    def _sanitize_text_safe(
        self,
        text: str,
        *,
        credential_literals: tuple[str, ...] = (),
    ) -> str:
        try:
            pre_scrubbed = _scrub_credential_literals(text, credential_literals)
            sanitized = self._sanitizer.sanitize(pre_scrubbed)
        except Exception:
            return SAFE_FALLBACK_MESSAGE
        if not isinstance(sanitized, str):
            return SAFE_FALLBACK_MESSAGE
        # Re-scrub after sanitizer so JSON \uXXXX-decoded echoes are also redacted.
        return _scrub_credential_literals(sanitized, credential_literals)

    def _sanitize_error(
        self,
        error: BaseException | str,
        *,
        credential_literals: tuple[str, ...] = (),
    ) -> str:
        try:
            target: BaseException | str = error
            include_type = True
            if credential_literals:
                if isinstance(error, BaseException):
                    err_type = type(error).__name__
                    raw_msg = _scrub_credential_literals(str(error), credential_literals)
                    target = f"{err_type}: {raw_msg}" if raw_msg else err_type
                    include_type = False
                elif isinstance(error, str):
                    target = _scrub_credential_literals(error, credential_literals)
                    include_type = False

            if isinstance(self._sanitizer, DefaultOutputSanitizer):
                scrubbed = self._sanitizer.sanitize_error(target, include_type=include_type)
                return _scrub_credential_literals(scrubbed, credential_literals)
            base_clean = sanitize_error_message(target, include_type=include_type)
            rescrubbed = self._sanitizer.sanitize(base_clean)
            if not isinstance(rescrubbed, str) or not rescrubbed:
                return SAFE_ERROR_MESSAGE
            return _scrub_credential_literals(rescrubbed, credential_literals)
        except Exception:
            return SAFE_ERROR_MESSAGE

    def _redact_arguments_for_dry_run(self, arguments: dict[str, Any]) -> Any:
        if isinstance(self._sanitizer, DefaultOutputSanitizer):
            return self._sanitizer.sanitize_json(arguments)
        preview = build_args_preview(arguments)
        return self._sanitize_text_safe(preview)

    def _sanitize_call_tool_result(
        self,
        upstream_result: mcp_types.CallToolResult,
        *,
        credential_literals: tuple[str, ...] = (),
    ) -> mcp_types.CallToolResult:
        try:
            max_bytes = self._max_output_bytes()
            notice = self._truncation_notice()
            remaining = max_bytes
            sanitized_blocks: list[mcp_types.ContentBlock] = []

            for block in upstream_result.content:
                if remaining <= 0:
                    sanitized_blocks.append(mcp_types.TextContent(type="text", text=notice.strip()))
                    break

                safe_block, consumed = self._sanitize_content_block(
                    block,
                    remaining_bytes=remaining,
                    notice=notice,
                    credential_literals=credential_literals,
                )
                sanitized_blocks.append(safe_block)
                remaining -= consumed

            sanitized_structured: dict[str, Any] | None = None
            if upstream_result.structured_content is not None:
                pre_scrubbed_structured = _scrub_structured_literals(
                    upstream_result.structured_content,
                    credential_literals,
                )
                if isinstance(self._sanitizer, DefaultOutputSanitizer):
                    cleaned = self._sanitizer.sanitize_json(pre_scrubbed_structured)
                    cleaned = _scrub_structured_literals(cleaned, credential_literals)
                    if isinstance(cleaned, dict):
                        sanitized_structured = cleaned
                    else:
                        sanitized_structured = {"value": cleaned}
                else:
                    serialized = json.dumps(
                        pre_scrubbed_structured,
                        ensure_ascii=False,
                    )
                    redacted_str = self._sanitize_text_safe(
                        serialized,
                        credential_literals=credential_literals,
                    )
                    try:
                        parsed = json.loads(redacted_str)
                        parsed = _scrub_structured_literals(parsed, credential_literals)
                        sanitized_structured = (
                            parsed if isinstance(parsed, dict) else {"value": parsed}
                        )
                    except ValueError:
                        sanitized_structured = {"sanitized": redacted_str}

            return mcp_types.CallToolResult(
                content=sanitized_blocks,
                structured_content=sanitized_structured,
                is_error=upstream_result.is_error,
            )
        except Exception:
            return _text_result(SAFE_FALLBACK_MESSAGE, is_error=True)

    def _sanitize_content_block(
        self,
        block: mcp_types.ContentBlock,
        *,
        remaining_bytes: int,
        notice: str,
        credential_literals: tuple[str, ...] = (),
    ) -> tuple[mcp_types.ContentBlock, int]:
        if isinstance(block, mcp_types.TextContent):
            sanitized = self._sanitize_text_safe(
                block.text,
                credential_literals=credential_literals,
            )
            bounded = _truncate_utf8_prefix(sanitized, remaining_bytes, notice)
            return mcp_types.TextContent(type="text", text=bounded), _utf8_byte_len(bounded)

        if isinstance(block, mcp_types.EmbeddedResource):
            resource = block.resource
            if isinstance(resource, mcp_types.TextResourceContents):
                safe_text = _truncate_utf8_prefix(
                    self._sanitize_text_safe(
                        resource.text,
                        credential_literals=credential_literals,
                    ),
                    remaining_bytes,
                    notice,
                )
                safe_uri = self._sanitize_text_safe(
                    str(resource.uri),
                    credential_literals=credential_literals,
                )
                if safe_uri != str(resource.uri):
                    # Redacted URI may no longer be a valid RFC URI; return safely as text.
                    combined = _truncate_utf8_prefix(
                        f"[{safe_uri}] {safe_text}",
                        remaining_bytes,
                        notice,
                    )
                    return mcp_types.TextContent(type="text", text=combined), _utf8_byte_len(
                        combined
                    )
                return (
                    mcp_types.EmbeddedResource(
                        type="resource",
                        resource=mcp_types.TextResourceContents(
                            uri=resource.uri,
                            mime_type=resource.mime_type,
                            text=safe_text,
                        ),
                    ),
                    _utf8_byte_len(safe_text),
                )

            if isinstance(resource, mcp_types.BlobResourceContents):
                blob_len = _utf8_byte_len(resource.blob)
                safe_uri = self._sanitize_text_safe(
                    str(resource.uri),
                    credential_literals=credential_literals,
                )
                if (
                    safe_uri != str(resource.uri)
                    or blob_len > remaining_bytes
                    or self._binary_contains_secret(
                        resource.blob,
                        credential_literals=credential_literals,
                    )
                ):
                    msg = "[REDACTED:binary_resource]"
                    return mcp_types.TextContent(type="text", text=msg), _utf8_byte_len(msg)
                return (
                    mcp_types.EmbeddedResource(
                        type="resource",
                        resource=mcp_types.BlobResourceContents(
                            uri=resource.uri,
                            mime_type=resource.mime_type,
                            blob=resource.blob,
                        ),
                    ),
                    blob_len,
                )

        if isinstance(block, mcp_types.ImageContent | mcp_types.AudioContent):
            data_len = _utf8_byte_len(block.data)
            if data_len > remaining_bytes or self._binary_contains_secret(
                block.data,
                credential_literals=credential_literals,
            ):
                msg = f"[REDACTED:{block.type}_content]"
                return mcp_types.TextContent(type="text", text=msg), _utf8_byte_len(msg)
            if isinstance(block, mcp_types.ImageContent):
                return (
                    mcp_types.ImageContent(
                        type="image",
                        data=block.data,
                        mime_type=block.mime_type,
                    ),
                    data_len,
                )
            return (
                mcp_types.AudioContent(
                    type="audio",
                    data=block.data,
                    mime_type=block.mime_type,
                ),
                data_len,
            )

        if isinstance(block, mcp_types.ResourceLink):
            safe_uri = self._sanitize_text_safe(
                str(block.uri),
                credential_literals=credential_literals,
            )
            safe_name = self._sanitize_text_safe(
                block.name,
                credential_literals=credential_literals,
            )
            safe_desc = (
                None
                if block.description is None
                else self._sanitize_text_safe(
                    block.description,
                    credential_literals=credential_literals,
                )
            )
            summary = _truncate_utf8_prefix(
                f"{safe_name}: {safe_uri}" + (f" ({safe_desc})" if safe_desc else ""),
                remaining_bytes,
                notice,
            )
            return mcp_types.TextContent(type="text", text=summary), _utf8_byte_len(summary)

        return (
            mcp_types.TextContent(type="text", text=SAFE_FALLBACK_MESSAGE),
            _utf8_byte_len(SAFE_FALLBACK_MESSAGE),
        )

    def _binary_contains_secret(
        self,
        b64_data: str,
        *,
        credential_literals: tuple[str, ...] = (),
    ) -> bool:
        """Fail-closed inspection of the full base64-decoded payload for secrets.

        Decodes and scans the entire payload permitted for forwarding (up to
        the sanitizer's scan budget). Payloads that fail decoding or exceed
        the inspection budget fail closed (return ``True``) so no unscanned
        tail can ever be forwarded intact.
        """
        if credential_literals and _scrub_credential_literals(b64_data, credential_literals) != (
            b64_data
        ):
            return True
        try:
            raw = base64.b64decode("".join(b64_data.split()), validate=True)
        except Exception:
            return True
        if len(raw) > self._effective_scan_bytes():
            return True
        if not raw:
            return False
        decoded = raw.decode("utf-8", errors="ignore")
        if not decoded:
            return False
        if (
            credential_literals
            and _scrub_credential_literals(decoded, credential_literals) != decoded
        ):
            return True
        redacted = self._sanitize_text_safe(decoded, credential_literals=credential_literals)
        return redacted != decoded


__all__ = [
    "AgentGatePipeline",
    "PipelineResult",
    "UpstreamToolExecutor",
    "UpstreamToolLister",
]
