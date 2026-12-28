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
