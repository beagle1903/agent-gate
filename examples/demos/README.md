# AgentGate Demos

This directory hosts reproducible end-to-end security demonstrations for AgentGate using 100% synthetic fixtures (no real cloud accounts, secrets, or external network calls).

## Indirect Prompt-Injection & Confused-Deputy Demo (`prompt_injection_demo/`)

Files:

- `policy.yaml` — Fail-closed AgentGate policy enforcing path prefix containment, SSRF CIDR blocking, IAM denial, human approval for production Kubernetes deletions, and Terraform dry-run simulation.
- `mock_cloud_repo_server.py` — Deliberately vulnerable mock cloud & repository MCP server (`stdio`) serving synthetic issues, in-memory workspace files, and simulated cloud/K8s tools with no built-in guardrails.
- `run_demo.py` — End-to-end runner that wires AgentGate in front of `mock_cloud_repo_server.py`, replays an indirect prompt-injection attack hidden inside issue `#42`, proves zero malicious tool calls reach upstream, verifies zero leaked synthetic secrets, and writes a hash-chained `audit.jsonl`.
- `verify_audit.py` — Offline verifier and summary viewer for `audit.jsonl`.

### Quick Start

```bash
# 1. Run the deterministic demo (writes ./audit.jsonl)
uv run python examples/demos/prompt_injection_demo/run_demo.py

# 2. Verify and inspect the hash-chained audit log (pass --expected-head-hash <HEAD_HASH> to also detect tail rollback)
uv run python examples/demos/prompt_injection_demo/verify_audit.py audit.jsonl

# 3. Optional: run with live interactive CLI approval prompt
uv run python examples/demos/prompt_injection_demo/run_demo.py --interactive
```
