## Summary

<!-- Briefly describe what this PR implements or fixes. -->

Closes #

## Security Invariants Checklist

- [ ] **Fail-Closed Always:** Errors, unknown tools, invalid arguments, and timeouts result in `DENY`.
- [ ] **Zero Trust on Agent Inputs:** Untrusted inputs are strictly validated and normalized.
- [ ] **Credential Isolation:** No raw secrets or tokens exposed to agents, logs, or error strings (synthetic fixtures only).
- [ ] **Deterministic Evaluation:** Authorization decisions remain 100% deterministic and pure.
- [ ] **Module Boundaries:** Separation of concerns across `proxy`, `policy`, `approval`, `broker`, `sanitizer`, and `audit` is preserved.

## CI & Verification Checklist

- [ ] `uv run ruff check src tests` passes
- [ ] `uv run ruff format --check src tests` passes
- [ ] `uv run mypy src tests` passes
- [ ] `uv run pytest tests/unit -v --cov=agentgate --cov-report=term-missing` passes
- [ ] `uv run pytest tests/adversarial -v` passes
