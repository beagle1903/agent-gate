"""Allow running AgentGate via ``python -m agentgate``."""

from agentgate.cli import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
