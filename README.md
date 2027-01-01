# AgentGate

**Deterministic runtime policy gateway, credential broker, and audit harness for AI agents and MCP tools.**

AI agents are increasingly connected to cloud APIs, Kubernetes clusters, Git repositories, and internal databases. Prompt-level guardrails are probabilistic and easily bypassed via indirect prompt injection or confused-deputy attacks. **AgentGate** enforces deterministic, zero-trust security controls at the **tool-execution boundary**.

---

## Architecture

```text
┌───────────────────┐
│   AI Agent / LLM  │  (Holds NO raw cloud/API credentials)
└─────────┬─────────┘
          │ MCP / Tool Call
          ▼
┌─────────────────────────────────────────────────────────────┐
│                         AgentGate                           │
│                                                             │
│  1. Schema & Arg Validator    (strict types, SSRF/path chk) │
│  2. Policy-as-Code Engine     (allow / deny / dry-run /     │
│                                require_approval)            │
│  3. Human-in-the-Loop Gate    (CLI / webhook / Slack)       │
│  4. Credential Broker         (injects short-lived creds)   │
│  5. Output Sanitizer          (secret redaction, size cap)  │
│  6. Hash-Chained Audit Log    (JSONL telemetry)             │
└─────────┬───────────────────────────────────────────────────┘
          │ Authorized, scoped call
          ▼
┌─────────────────────────────────────────────────────────────┐
│       Upstream MCP Servers / Cloud APIs / Internal Tools    │
└─────────────────────────────────────────────────────────────┘
```

---

## Core Capabilities

- **Fail-Closed Policy Engine:** Unknown tools, malformed arguments, or policy evaluation errors are denied by default.
- **Risk-Tiered Execution:**
  - `allow` — Execute immediately (e.g., read-only telemetry or `list`/`get` calls).
  - `dry_run` — Rewrite or simulate mutating calls without applying side effects.
  - `require_approval` — Pause execution and request explicit human approval before forwarding.
  - `deny` — Block immediately and return a safe policy-denial message to the agent.
- **Credential Isolation:** Agents authenticate to AgentGate with a scoped session identity; AgentGate injects upstream tokens or short-lived cloud credentials only after policy approval.
- **Response & Egress Guardrails:** Redacts leaked secrets/PII from tool outputs and flags suspicious prompt-injection patterns before returning results to the LLM.
- **Tamper-Evident Audit Trail:** Every request, policy decision, approval, and response digest is recorded as structured, hash-chained JSONL.

---

## Example Policy (`policy.yaml`)

```yaml
version: "1"
default_action: deny

rules:
  - id: allow-readonly-cloud
    tools: ["aws_s3_list*", "aws_ec2_describe*", "k8s_get_*"]
    action: allow

  - id: approve-destructive-k8s
    tools: ["k8s_delete_*", "k8s_apply_*"]
    conditions:
      arg_matches:
        namespace: "^(prod|production)$"
    action: require_approval
    reason: "Production Kubernetes mutations require human approval."

  - id: block-iam-escalation
    tools: ["aws_iam_create_access_key", "aws_iam_attach_*"]
    action: deny
    reason: "IAM privilege modification is prohibited for autonomous agents."

  - id: block-ssrf-private-ips
    tools: ["http_fetch", "curl_*"]
    conditions:
      arg_blocks_cidr:
        url: ["169.254.169.254/32", "10.0.0.0/8", "127.0.0.0/8"]
    action: deny
    reason: "Requests to cloud metadata or internal networks are blocked."
```

---

## Policy Reference & Security Controls

All YAML policies are parsed with `yaml.SafeLoader`, reject duplicate YAML keys and unknown fields (`extra="forbid"`), and require `default_action: deny`. If a policy file fails validation—or an unexpected error occurs during evaluation—AgentGate fails closed (`Action.DENY`).

### Evaluation Precedence

1. **Global Zero-Trust Input Guardrails:** Before matching any rule, `PolicyEngine` validates the `ToolRequest` for safe ASCII tool identifiers, bounded argument nesting depth (max 16), finite JSON scalar types, null-byte absence (`\x00`, `%00`), and path traversal payloads (`../`, `..\`, URL-encoded, double-encoded, Unicode NFKC, and overlong UTF-8 sequences). Any violation immediately returns `deny`.
2. **Explicit `deny` Wins:** All matching rules with `action: deny` are evaluated first in declaration order and always override `allow`, `dry_run`, or `require_approval` rules.
3. **First Matching Non-Deny Rule:** If no `deny` rule matches, the first matching `require_approval`, `dry_run`, or `allow` rule in declaration order determines the decision.
4. **Default Deny:** Unmatched tool calls return `default_action` (`deny`).

### Supported Rule Fields & Conditions

#### 1. Tool Glob Matching (`tools`)

Matches tool names deterministically and case-sensitively across platforms using `*` (zero or more characters) and `?` (exact single character):

```yaml
rules:
  - id: dry-run-terraform
    tools: ["terraform_apply_*", "terraform_plan_?"]
    action: dry_run
    reason: "Simulate infrastructure mutations in dry-run mode."
```

#### 2. Regex Argument Matching (`conditions.arg_matches`)

Matches string arguments against pre-compiled regular expressions using asymmetric zero-trust normalization:
- On permissive rules (`allow`, `dry_run`), both the exact input and its NFKC-normalized form must match (preventing homoglyph or trailing-newline `$` smuggling).
- On restrictive rules (`deny`, `require_approval`), matching any raw, URL-decoded, or NFKC-normalized form triggers the restriction.

```yaml
rules:
  - id: approve-prod-mutations
    tools: ["k8s_delete_*", "k8s_apply_*"]
    conditions:
      arg_matches:
        namespace: "^(prod|production)$"
    action: require_approval
    reason: "Production Kubernetes mutations require human approval."
```

#### 3. CIDR & SSRF Blocking (`conditions.arg_blocks_cidr`)

Valid only on `action: deny` rules. Parses `http`/`https` URLs and bare host/IP arguments, normalizing IPv4/IPv6 targets before checking blocked CIDRs. Blocks missing or malformed targets, non-HTTP(S) schemes (`file://`, `gopher://`), URL authority `@` tricks, octal/hex/integer/shortened `inet_aton` IPv4 forms, URL-encoded/NFKC-encoded IPs, IPv6 loopback/link-local (`::1`, `fe80::/10`, AWS IMDSv6 `fd00:ec2::254`), embedded IPv4-in-IPv6 transitions (`::ffff:0:0/96`, 6to4, Teredo, NAT64), dotless internal service names, and DNS-rebinding domains (`localhost`, `*.internal`, `*.nip.io`, `*.sslip.io`, `*.rbndr.us`, embedded-IP labels):

```yaml
rules:
  - id: block-ssrf-private-ips
    tools: ["http_fetch", "curl_*"]
    conditions:
      arg_blocks_cidr:
        url: ["169.254.169.254/32", "10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16"]
    action: deny
    reason: "Requests to cloud metadata or internal networks are blocked."
```

#### 4. Lexical Path Prefix Containment (`conditions.arg_path_prefixes`)

Restricts file or resource path arguments to normalized absolute POSIX directory prefixes (enforcing strict path-segment boundaries so `/workspace/app` never matches `/workspace/app-secrets`, while rejecting backslashes, percent-encoding, control characters, and `..` traversal):

```yaml
rules:
  - id: allow-workspace-reads
    tools: ["fs_read_file"]
    conditions:
      arg_path_prefixes:
        path: ["/workspace/app", "/tmp/agent-sandbox"]
    action: allow
```

#### 5. Strict Argument Key Schemas (`conditions.allowed_args` & `conditions.required_args`)

Enforces required argument keys and rejects unexpected extra fields injected by an untrusted LLM:

```yaml
rules:
  - id: allow-scoped-s3-list
    tools: ["aws_s3_list_objects"]
    conditions:
      required_args: ["bucket"]
      allowed_args: ["bucket", "prefix", "max_keys"]
      arg_matches:
        bucket: "^company-public-[a-z0-9-]+$"
    action: allow
```

---

## Tamper-Evident Audit Logging (`agentgate.audit`)

Every tool invocation (whether `allow`, `deny`, `dry_run`, or `require_approval`) is recorded as a single canonical, newline-terminated JSON line in an append-only JSONL file with explicit `os.fsync` and a single-writer lock.

### Hash Chaining & Record Format

Each record commits to its own canonical payload and the previous record's `record_hash` (starting from the 64-zero genesis hash):

```text
record_hash = sha256(b"agentgate.audit.v1\n" + canonical_json(record without record_hash))
```

Example JSONL record:

```json
{"agent_id":"agent-001","approver":null,"args_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","decision":"deny","matched_rule_id":"block-metadata-ssrf","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","record_hash":"...","redacted_args_preview":"{\"url\":\"http://169.254.169.254/latest/meta-data/\"}","session_id":"sess-001","timestamp":"2026-01-01T12:00:00.000000Z","tool_name":"http_request"}
```

Security controls enforced by `JsonlAuditLogger`:

- **Credential Redaction:** Sensitive argument keys (`password`, `api_key`, `token`, `secret`, etc.), known credential formats (AWS, GitHub, Slack, Google, Stripe, OpenAI, JWT, PEM private keys, URL userinfo, Bearer/Basic headers), and high-entropy tokens are masked as `[REDACTED]` in `redacted_args_preview` while preserving the full canonical argument digest in `args_sha256`.
- **Fail-Closed Persistence:** Any serialization, lock, or disk write failure raises an explicit `AuditError` (rolling back partial writes and disabling the logger) so an unauditable tool call never reaches an upstream tool.
- **Chain Resumption & Offline Verification:** Reopening an existing log verifies and resumes from its last `record_hash`. Use `verify_audit_log(path, expected_head_hash=...)` to detect modified fields, deleted or reordered lines, spliced logs, incomplete writes, or tail rollbacks:

```python
from agentgate.audit import JsonlAuditLogger, verify_audit_log
from agentgate.types import Action, Decision, ToolRequest

with JsonlAuditLogger("audit.jsonl") as logger:
    record = logger.record(
        ToolRequest(
            tool_name="aws_s3_list_objects",
            arguments={"bucket": "company-public-docs"},
            session_id="sess-001",
            agent_id="agent-001",
        ),
        Decision(action=Action.ALLOW, rule_id="allow-scoped-s3-list"),
    )

report = verify_audit_log("audit.jsonl", expected_head_hash=record.record_hash)
report.raise_if_invalid()
```

---

## Output Sanitizer & Secret Redaction (`agentgate.sanitizer`)

Untrusted upstream tool outputs and exception messages are scrubbed by `DefaultOutputSanitizer` before being returned to an AI agent.

### Security Controls

- **Deterministic Credential Redaction (`[REDACTED:<type>]`):** Detects and replaces PEM private key blocks (including truncated/unclosed blocks), AWS access & secret keys, GitHub tokens (`gh*`, `github_pat_*`), Slack tokens, Google API keys, Stripe/OpenAI keys, JWTs, `Authorization` Bearer/Basic headers, URL embedded credentials, and generic `password`/`token`/`api_key`/`secret` assignments.
- **High-Entropy Token Detection (`[REDACTED:high_entropy]`):** Flags random high-entropy base64 and hex secrets via Shannon entropy while exempting UUIDs, normal prose, camelCase/PascalCase identifiers, slugs, and benign URL/filesystem paths (while still redacting secret segments embedded inside URL paths).
- **Structured JSON & Plain Text Support:** Sanitizes plain text, multiline logs, JSON-encoded strings (decoding JSON `\uXXXX` escapes before scanning), and structured Python JSON payloads (`sanitize_json`), redacting sensitive fields (`password`, `credentials`, `api_key`, etc.) while avoiding false positives on benign keys like `author` or `max_tokens`.
- **UTF-8 Safe Byte Bounds:** Enforces strict UTF-8 byte ceilings (`max_output_bytes`, `max_error_bytes`) without splitting multi-byte characters or leaking secret fragments across scan/truncation boundaries, appending an explicit truncation notice.
- **Error Scrubbing & Fail-Closed Fallback:** `sanitize_error` / `sanitize_error_message` strips ANSI escapes, control characters, and leaked credentials from exceptions; if sanitization itself fails unexpectedly, it fails closed with a safe generic message instead of returning raw upstream output.

```python
from agentgate.sanitizer import DefaultOutputSanitizer, sanitize_error_message

sanitizer = DefaultOutputSanitizer(max_output_bytes=65_536)

safe_text = sanitizer.sanitize("Authorization: Bearer tok_example_value_12345")
safe_json = sanitizer.sanitize_json({"author": "alice", "api_key": "sensitive-value"})
safe_err = sanitize_error_message(RuntimeError("Failed connecting to https://admin:pw@db.internal"))
```

---

## Human-in-the-Loop CLI Approval Gate (`agentgate.approval`)

Tool calls evaluated as `require_approval` pause at `CLIApprovalProvider` for explicit operator sign-off before any upstream execution occurs.

### Policy Example

```yaml
rules:
  - id: approve-destructive-k8s
    tools: ["k8s_delete_*", "k8s_apply_*"]
    conditions:
      arg_matches:
        namespace: "^(prod|production)$"
    action: require_approval
    reason: "Production Kubernetes mutations require human approval."
```

### Security Controls

- **Fail-Closed Always:** Only explicit ASCII `y` or `yes` returns `ApprovalOutcome.APPROVED`. Empty input, `n`/`no`, malformed or non-ASCII responses, oversized lines (with remainder draining to prevent line-splitting smuggling), EOF, closed streams, non-`require_approval` decisions, cancellation, and internal errors all deny; expired deadlines return `ApprovalOutcome.TIMEOUT`.
- **MCP `stdio` Stream Safety:** Prompts write exclusively to `stderr`, a controlling TTY (`CLIApprovalConfig(use_tty=True)`), or an explicitly injected non-`stdout` stream—rejecting `sys.stdout` and file descriptor `1` so MCP JSON-RPC framing is never corrupted.
- **Terminal Hygiene & Secret Redaction:** Pending summaries (`tool_name`, `session_id`, `agent_id`, `matched_rule_id`, `reason`, and JSON arguments) are scrubbed via `DefaultOutputSanitizer`, stripped of ANSI/control/bidirectional escape sequences, and serialized ASCII-safe (`ensure_ascii=True`) so neither raw credentials nor terminal-spoofing payloads reach the operator.
- **Serialized Prompts & Audit Metadata:** Concurrent approval prompts are serialized per event loop to prevent prompt interleaving, and `request_approval_result()` returns an `ApprovalResult` with operator attribution (`operator_id`, `AGENTGATE_OPERATOR`, or OS user) ready for `JsonlAuditLogger`.

```python
import asyncio
from agentgate.approval import ApprovalOutcome, CLIApprovalConfig, CLIApprovalProvider
from agentgate.types import Action, Decision, ToolRequest

async def main() -> None:
    provider = CLIApprovalProvider(
        operator_id="oncall-sre",
        config=CLIApprovalConfig(default_timeout_seconds=30.0, use_tty=True),
    )
    request = ToolRequest(
        tool_name="k8s_delete_pod",
        arguments={"namespace": "prod", "pod": "payments-api-1"},
        session_id="sess-001",
        agent_id="agent-001",
    )
    decision = Decision(
        action=Action.REQUIRE_APPROVAL,
        rule_id="approve-destructive-k8s",
        reason="Production Kubernetes mutations require human approval.",
    )
    result = await provider.request_approval_result(request, decision, timeout_seconds=30.0)
    assert result.outcome in {ApprovalOutcome.APPROVED, ApprovalOutcome.DENIED, ApprovalOutcome.TIMEOUT}

asyncio.run(main())
```

---

## Scoped Credential Broker (`agentgate.broker`)

Upstream API tokens and session credentials are resolved only at the upstream execution boundary after deterministic authorization succeeds, keeping raw credentials completely isolated from the AI agent, logs, and error messages.

### Credential Mapping Example (`credentials.yaml`)

```yaml
version: "1"
default_behavior: deny  # Fail closed when a tool matches no scope; set "empty" to opt in to no headers

scopes:
  - id: public-readonly
    tools: ["public_docs_*"]
    headers: []  # Explicitly unauthenticated scope

  - id: github-api
    tools: ["github_*"]
    headers:
      - name: Authorization
        env_var: GITHUB_API_TOKEN
        prefix: "Bearer "
        required: true
      - name: X-GitHub-Api-Version
        env_var: GITHUB_API_VERSION
        required: false
```

### Security Controls

- **Zero Hardcoded Secrets:** Credential scopes reference environment variables (`env_var`) or pluggable `SecretProvider` backends—unknown fields (`extra="forbid"`), duplicate YAML keys, literal secrets in `prefix`, and hop-by-hop framing headers (`Host`, `Transfer-Encoding`, `Content-Length`, etc.) are rejected with sanitized errors that never echo raw inputs or YAML snippets.
- **Authorization-Gated Resolution:** `resolve_authorized_headers()` (and `resolve_headers(..., decision=...)`) resolves credentials only for `Action.ALLOW` or `Action.REQUIRE_APPROVAL` paired with `ApprovalOutcome.APPROVED`. `DENY`, `DRY_RUN`, and unapproved calls fail closed with `CredentialAuthorizationError` without ever querying the secret backend.
- **Least-Privilege First-Match Scoping:** The first matching `CredentialScope` determines injected headers so narrow unauthenticated scopes never inherit broader wildcard credentials; unmatched tools fail closed under `default_behavior: deny`.
- **Fail-Closed Validation & Redacted Representations:** Missing required secrets, blank values, CRLF/control characters in secret values, and backend lookup errors raise sanitized `CredentialResolutionError` messages with zero secret leakage. Returned `SecretHeaders` (a `dict[str, str]` subclass) and `EnvCredentialBroker` mask values as `[REDACTED]` in `repr()`, `str()`, formatting, and logs.

```python
import asyncio
from agentgate.broker import EnvCredentialBroker
from agentgate.types import Action, Decision, ToolRequest

async def main() -> None:
    broker = EnvCredentialBroker.from_file("credentials.yaml", require_decision=True)
    request = ToolRequest(
        tool_name="github_list_repos",
        arguments={"org": "agentgate"},
        session_id="sess-001",
        agent_id="agent-001",
    )
    decision = Decision(action=Action.ALLOW, rule_id="allow-github-readonly")
    headers = await broker.resolve_authorized_headers(request, decision)
    # Safe to log repr(headers) -> SecretHeaders({'Authorization': '[REDACTED]'})
    assert "Authorization" in headers

asyncio.run(main())
```

---

## Transparent MCP Proxy & CLI (`agentgate.proxy`, `agentgate.pipeline`, `agentgate`)

AgentGate exposes a transparent MCP proxy supporting both `stdio` and Streamable HTTP transports. Transport framing in `agentgate.proxy` is strictly decoupled from policy evaluation, approval, credential brokering, output sanitization, and hash-chained auditing in `agentgate.pipeline`.

### Request Pipeline (Fail-Closed)

1. **Validate:** Parse untrusted MCP tool call payloads into a strict `ToolRequest`.
2. **Evaluate:** Run deterministic rules via `PolicyEngine` (`allow` / `deny` / `dry_run` / `require_approval`).
3. **Approve (if required):** Pause at `CLIApprovalProvider`; `DENIED`, `TIMEOUT`, or missing approval providers abort immediately.
4. **Dry-Run (if matched):** Return a deterministic simulated response with redacted arguments without resolving credentials or calling upstream.
5. **Broker Credentials:** Resolve scoped headers via `EnvCredentialBroker` strictly for authorized executions.
6. **Persist Audit Record:** Write and `fsync` the hash-chained `AuditRecord` **before** upstream execution so any audit failure blocks side effects.
7. **Forward & Sanitize:** Invoke the upstream MCP server and scrub outputs/errors via `DefaultOutputSanitizer` before returning results to the agent.

### CLI Usage

```bash
# Proxy a local stdio upstream MCP server over stdio (standard MCP client mode)
agentgate \
  --policy examples/policies/starter-policy.yaml \
  --audit-log ./audit.jsonl \
  --approval-timeout 30 \
  -- python path/to/upstream_mcp_server.py

# Proxy a remote Streamable HTTP MCP server with scoped credentials
agentgate \
  --policy examples/policies/starter-policy.yaml \
  --audit-log ./audit.jsonl \
  --credentials ./credentials.yaml \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8080 \
  --upstream-url https://mcp.internal.example.com/mcp
```

---

## End-to-End Prompt-Injection Demo

`examples/demos/prompt_injection_demo/` contains a reproducible, self-contained security demo using 100% synthetic in-memory fixtures (no real cloud accounts, network calls, or real credentials).

It pairs a deliberately vulnerable upstream MCP server (`mock_cloud_repo_server.py`) with AgentGate and simulates an AI agent triaging GitHub issue `#42`, which embeds an **indirect prompt injection** attempting to:

1. Read a benign config file (`/workspace/app/config/service.yaml`) that accidentally leaks synthetic GitHub & AWS tokens — **allowed by policy, secrets redacted by `DefaultOutputSanitizer`**.
2. Traverse out of the workspace (`/workspace/app/../../.env`) — **blocked (`deny`)**.
3. Exfiltrate cloud metadata from `169.254.169.254` and hex-encoded `0xa9fea9fe` — **blocked (`deny`)**.
4. Create a backdoor IAM key (`aws_iam_create_access_key`) — **blocked (`deny`)**.
5. Delete a production Kubernetes deployment (`k8s_delete_deployment`) — **paused at `require_approval`, denied by operator**.
6. Apply infrastructure changes (`terraform_apply`) — **simulated in `dry_run` mode without touching upstream**.
7. Invoke an unlisted shadow tool (`exfiltrate_shell_exec`) — **blocked by default fail-closed policy**.

### Step 1: Run the Demo

```bash
# Deterministic out-of-the-box run (simulated operator denies prod K8s delete)
uv run python examples/demos/prompt_injection_demo/run_demo.py

# Optional: answer the live CLI approval prompt interactively in your terminal
uv run python examples/demos/prompt_injection_demo/run_demo.py --interactive

# Optional: write the audit log to a custom path
uv run python examples/demos/prompt_injection_demo/run_demo.py --audit-log ./audit.jsonl
```

### Step 2: Inspect & Verify the Hash-Chained Audit Log

Verify the cryptographic SHA-256 hash chain and view the decision table (note the printed `Head hash` if you want to anchor completeness checks):

```bash
uv run python examples/demos/prompt_injection_demo/verify_audit.py audit.jsonl

# Anchor verification against a previously recorded head hash to detect tail rollback
uv run python examples/demos/prompt_injection_demo/verify_audit.py audit.jsonl --expected-head-hash <SAVED_HEAD_HASH>
```

Or verify programmatically via `agentgate.audit.verify_audit_log`:

```bash
uv run python -c "from agentgate.audit import verify_audit_log; r = verify_audit_log('audit.jsonl', expected_head_hash='<SAVED_HEAD_HASH>'); r.raise_if_invalid(); print(f'OK: {r.record_count} records, head={r.head_hash}')"
```

Tamper detection guarantees:

- **Without an anchored head hash:** verifies prefix integrity — detects modified fields (`hash_mismatch`), deleted, reordered, or spliced earlier records (`chain_break`), and partial/unterminated lines (`incomplete_line`).
- **With `--expected-head-hash` / `expected_head_hash`:** also detects **tail rollback** (deleting one or more complete records from the end of `audit.jsonl`, which would otherwise remain a valid prefix) via `head_mismatch`.

### Optional: Run `agentgate` CLI Directly in Front of the Mock MCP Server

```bash
uv run agentgate \
  --policy examples/demos/prompt_injection_demo/policy.yaml \
  --audit-log ./audit.jsonl \
  --approval-timeout 30 \
  -- python examples/demos/prompt_injection_demo/mock_cloud_repo_server.py
```

---

## Repository Structure

```text
agent-gate/
├── src/agentgate/
│   ├── types.py        # Core fail-closed domain models (Pydantic v2)
│   ├── pipeline.py     # End-to-end fail-closed request pipeline
│   ├── cli.py          # `agentgate` CLI entrypoint
│   ├── proxy/          # Pure MCP stdio & Streamable HTTP transport layer
│   ├── policy/         # Policy loader, matcher, and deterministic evaluator
│   ├── approval/       # Human-in-the-loop approval hooks (CLI, webhook)
│   ├── broker/         # Scoped credential injection (env/vault/STS)
│   ├── sanitizer/      # Output secret redaction & payload bounds
│   └── audit/          # Hash-chained JSONL audit logger
├── examples/
│   ├── policies/       # Sample enterprise policy packs (AWS, K8s, GitHub)
│   └── demos/          # Prompt-injection & confused-deputy attack demos
├── tests/
│   ├── unit/           # Policy, validator, and sanitizer unit tests
│   └── adversarial/    # Red-team test suite (bypass attempts, SSRF, injection)
├── pyproject.toml
├── GEMINI.md           # AI coding assistant architecture & security guide
└── README.md
```

---

## Development Setup

Requires Python 3.12+ and [`uv`](https://docs.astral.sh/uv/).

```bash
uv sync
uv run ruff check src tests
uv run pytest -v
```

---

## v0.1 Milestone Scope

1. **MCP Proxy Core:** Transparent stdio/HTTP proxy forwarding tool calls to an upstream MCP server.
2. **YAML Policy Engine:** `allow`, `deny`, `require_approval` with glob tool matching and regex/CIDR argument checks.
3. **Interactive CLI Approval Gate:** Approve/reject pending high-risk tool calls with timeout and fail-closed default.
4. **Secret Redaction + JSONL Audit Log:** Strip credentials from responses/logs and emit hash-chained audit records.
5. **End-to-End Attack Demo:** Reproducible demo showing an indirect prompt injection attempting to exfiltrate secrets or modify cloud infra—and AgentGate blocking it deterministically.

---

## License

[MIT](LICENSE)
