# GEMINI.md — AgentGate Development Guide

This file defines the architecture, security invariants, and engineering standards for **AgentGate**, a deterministic runtime policy gateway and sandbox harness for AI agents and MCP tool calls.

---

## 1. Project Mission

Build a production-grade, fail-closed security proxy that sits between AI agents and external tools/cloud APIs. AgentGate treats every agent-initiated tool call as **untrusted input** (assuming the LLM may be compromised by prompt injection) and enforces deterministic security policies before any side effect occurs.

---

## 2. Tech Stack

- **Language & Runtime:** Python 3.12+ managed with `uv`
- **Core Libraries:** `asyncio`, `pydantic` v2 (strict validation), `pyyaml`, `mcp` SDK
- **Testing & Linting:** `pytest`, `pytest-asyncio`, `ruff`

Keep external dependencies minimal and auditable. Avoid heavyweight frameworks in the critical security path.

---

## 3. Non-Negotiable Security Invariants

Every change to this repository MUST preserve the following invariants:

1. **Fail-Closed Always:**
   - Any policy syntax error, missing rule, unknown tool, argument validation failure, approval timeout, or internal exception MUST result in `DENY`.
2. **Zero Trust on Agent Inputs:**
   - Treat tool names, arguments, and upstream tool outputs as hostile.
   - Validate argument schemas strictly (reject unexpected fields or path/CIDR bypasses like URL-encoded IPs, DNS rebinding targets, or `../` traversal).
3. **Credential Isolation:**
   - Upstream API keys, cloud tokens, and secrets must NEVER be exposed to the agent, logged in plaintext, or included in error messages returned to the LLM.
4. **Deterministic Evaluation:**
   - Core authorization decisions (`allow`, `deny`, `dry_run`, `require_approval`) MUST be 100% deterministic. Never delegate an authorization decision to an LLM.
5. **Tamper-Evident Auditing:**
   - Every tool invocation (allowed or denied) must emit a structured audit record containing timestamp, session/agent ID, tool name, redacted argument hash/preview, matched rule ID, decision, approver (if applicable), and previous-record hash.

---

## 4. Module Boundaries

Maintain strict separation of concerns so each security control is independently testable:

- `proxy`: Transport handling (MCP stdio / Streamable HTTP / JSON-RPC framing). Contains **no** policy logic.
- `policy`: Pure, stateless policy loading and evaluation (`Evaluate(ctx, Request) -> Decision`). Must be fast and side-effect free.
- `approval`: Async human-in-the-loop gate (`RequestApproval(ctx, Request, Decision) -> Approved | Denied | Timeout`).
- `broker`: Resolves and injects scoped credentials only for approved requests.
- `sanitizer`: Inspects and redacts tool responses (regex/entropy secret detection, max byte truncation) before returning data to the agent.
- `audit`: Append-only, hash-chained JSONL writer with atomic flush.

---

## 5. Testing Requirements

Security tooling is only credible if its test suite tries to break it.

- **Unit Tests:** 100% coverage on policy matching, fail-closed edge cases, and secret redaction.
- **Adversarial Tests (`tests/adversarial/`):** Maintain a dedicated suite testing:
  - Unknown/unlisted tools
  - Glob/regex bypass attempts and Unicode/URL-encoding tricks
  - SSRF payloads (IPv4/IPv6 loopback, link-local `169.254.169.254`, octal/hex IP encodings)
  - Approval timeouts and malformed responses
  - Secret leakage in upstream tool outputs and error strings

---

## 6. v0.1 Implementation Order

When building v0.1, follow this sequence and verify tests at each step:

1. **Core types & Policy Engine** (`policy` package + YAML loader + unit tests)
2. **Audit Logger & Output Sanitizer** (`audit` + `sanitizer` packages + secret-redaction tests)
3. **Approval Gate** (`approval` CLI provider with timeout + fail-closed test)
4. **MCP Proxy & Credential Broker** (`proxy` + `broker` wiring the full request pipeline)
5. **Adversarial Suite & End-to-End Demo** (mock vulnerable cloud/repo MCP server + prompt-injection demo script)

---

## 7. Coding & PR Conventions

- **One PR per Ticket:** Every GitHub issue/ticket MUST be implemented on its own dedicated branch (e.g., `feat/issue-<id>-<short-name>`) and opened as a separate Pull Request referencing `Closes #<id>`. Never commit ticket implementations directly to `main` or bundle multiple tickets into one PR.
- **CI Required on Every PR:** Every PR MUST pass all CI steps (`ruff check`, `ruff format --check`, `mypy`, unit tests with coverage, and adversarial security tests) before merging.
- **Resolve Handled PR Comments:** Whenever a PR review comment is addressed (fixed and replied to inline), resolve the corresponding review thread on GitHub.
- Prefer explicit error handling over silent fallbacks.
- Keep policy evaluation pure and benchmarkable.
- Document every new policy condition or security control in `README.md` with a concrete YAML example.
- Never commit real credentials, tokens, or `.env` files; use synthetic test fixtures only.
