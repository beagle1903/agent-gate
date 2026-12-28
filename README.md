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

## Repository Structure

```text
agent-gate/
├── src/agentgate/
│   ├── types.py        # Core fail-closed domain models (Pydantic v2)
│   ├── proxy/          # MCP / HTTP tool-call proxy & transport layer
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
