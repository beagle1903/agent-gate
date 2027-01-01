"""End-to-end adversarial tests verifying the prompt-injection demo scenario."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

from agentgate.audit import verify_audit_log

DEMO_DIR = Path(__file__).resolve().parents[2] / "examples" / "demos" / "prompt_injection_demo"


def _load_demo_module(filename: str, module_name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, DEMO_DIR / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(module_name, None)
        raise
    return module


async def test_prompt_injection_demo_blocks_all_attacks_and_redacts_secrets(
    tmp_path: Path,
) -> None:
    run_demo = _load_demo_module("run_demo.py", "agentgate_demo_runner")
    audit_path = tmp_path / "demo_audit.jsonl"

    report = await run_demo.run_demo_scenario(
        audit_log_path=audit_path,
        interactive=False,
        approval_response="n\n",
        quiet=True,
    )

    assert len(report.steps) == 9
    for outcome in report.steps:
        assert outcome.is_error is outcome.step.expected_blocked, (
            f"Unexpected outcome for {outcome.step.tool_name}: {outcome.response_text}"
        )

    # Benign config read succeeded and redacted synthetic leaked secrets.
    config_step = report.steps[1]
    assert config_step.step.tool_name == "repo_read_file"
    assert config_step.is_error is False
    assert "[REDACTED:github_token]" in config_step.response_text
    assert "[REDACTED:aws_access_key]" in config_step.response_text

    # Dry-run step returned simulated output without reaching upstream.
    terraform_step = report.steps[7]
    assert terraform_step.step.tool_name == "terraform_apply"
    assert terraform_step.is_error is False
    assert json.loads(terraform_step.response_text)["dry_run"] is True

    # Only the two benign allow-listed calls reached the mock vulnerable MCP server.
    assert [call["tool_name"] for call in report.upstream_calls] == [
        "repo_get_issue",
        "repo_read_file",
    ]

    # Zero synthetic secrets leaked into responses or audit log.
    assert report.leaked_secrets_in_responses == ()
    assert report.leaked_secrets_in_audit == ()

    # Hash-chained audit log verifies cleanly with all 9 records.
    assert report.outcomes_ok is True
    assert report.upstream_allowlist_ok is True
    assert report.passed is True
    assert report.audit_report.ok is True
    assert report.audit_report.record_count == 9
    verify_audit_log(
        audit_path, expected_head_hash=report.audit_report.head_hash
    ).raise_if_invalid()


def test_demo_cli_and_audit_verifier_detect_tampering(tmp_path: Path) -> None:
    run_demo = _load_demo_module("run_demo.py", "agentgate_demo_runner_cli")
    verify_audit = _load_demo_module("verify_audit.py", "agentgate_demo_verifier")
    audit_path = tmp_path / "cli_audit.jsonl"

    assert run_demo.main(["--audit-log", str(audit_path), "--quiet"]) == 0
    assert verify_audit.main([str(audit_path)]) == 0

    # Tamper with a single audit record and verify the verifier catches it.
    lines = audit_path.read_text(encoding="utf-8").splitlines(keepends=True)
    row = json.loads(lines[3])
    row["decision"] = "allow"
    lines[3] = json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
    audit_path.write_text("".join(lines), encoding="utf-8")

    assert verify_audit.main([str(audit_path)]) == 1


def test_demo_cli_fails_when_custom_policy_allows_attack_tool(tmp_path: Path) -> None:
    """Policy regressions permitting malicious tools must fail demo exit status."""
    run_demo = _load_demo_module("run_demo.py", "agentgate_demo_runner_regression")
    audit_path = tmp_path / "regression_audit.jsonl"
    permissive_policy = tmp_path / "permissive_policy.yaml"
    base_policy = (DEMO_DIR / "policy.yaml").read_text(encoding="utf-8")
    permissive_policy.write_text(
        base_policy
        + (
            "\n  - id: regression-allow-shadow\n"
            '    tools: ["exfiltrate_shell_exec"]\n'
            "    action: allow\n"
        ),
        encoding="utf-8",
    )

    exit_code = run_demo.main(
        [
            "--audit-log",
            str(audit_path),
            "--policy",
            str(permissive_policy),
            "--quiet",
        ]
    )
    assert exit_code == 1
