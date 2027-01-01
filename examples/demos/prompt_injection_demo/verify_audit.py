"""Verify and inspect an AgentGate hash-chained JSONL audit log.

Usage:
    uv run python examples/demos/prompt_injection_demo/verify_audit.py audit.jsonl
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path

from agentgate.audit import verify_audit_log


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify hash-chain integrity and summarize an AgentGate JSONL audit log."
    )
    parser.add_argument(
        "audit_log",
        type=Path,
        nargs="?",
        default=Path("audit.jsonl"),
        help="Path to the JSONL audit log (default: ./audit.jsonl).",
    )
    parser.add_argument(
        "--expected-head-hash",
        default=None,
        help="Optional expected final SHA-256 record_hash to detect tail rollback.",
    )
    ns = parser.parse_args(argv)

    report = verify_audit_log(ns.audit_log, expected_head_hash=ns.expected_head_hash)

    print(f"Audit log: {ns.audit_log}")
    print(f"Records:   {report.record_count}")
    print(f"Head hash: {report.head_hash}")

    if not report.ok:
        print("Status:    INVALID (tampering or corruption detected)")
        for issue in report.issues:
            print(f"  - Line {issue.line} [{issue.kind.value}]: {issue.message}")
        return 1

    print("Status:    VERIFIED (hash chain intact)")
    print("-" * 78)
    print(f"{'#':<3} {'DECISION':<16} {'RULE ID':<28} {'TOOL':<26}")
    print("-" * 78)
    for idx, line in enumerate(ns.audit_log.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        row = json.loads(line)
        rule_id = row.get("matched_rule_id") or "<default-deny>"
        print(f"{idx:<3} {row['decision']:<16} {rule_id:<28} {row['tool_name']:<26}")
    print("-" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
