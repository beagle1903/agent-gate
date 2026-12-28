"""Safe YAML policy parser and loader with duplicate-key rejection."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from pydantic import ValidationError
from yaml.nodes import MappingNode

from agentgate.policy.exceptions import PolicyError, PolicyLoadError, PolicyValidationError
from agentgate.policy.schema import PolicyDocument

if TYPE_CHECKING:
    from agentgate.policy import PolicyEvaluator


def _check_no_duplicate_yaml_keys(node: yaml.Node) -> None:
    """Recursively inspect a composed YAML AST and reject duplicate mapping keys."""
    if isinstance(node, MappingNode):
        seen_keys: set[tuple[str, str]] = set()
        for key_node, value_node in node.value:
            key_signature = (key_node.tag, str(key_node.value))
            if key_signature in seen_keys:
                msg = f"Duplicate YAML key '{key_node.value}' detected in policy document."
                raise PolicyLoadError(msg)
            seen_keys.add(key_signature)
            _check_no_duplicate_yaml_keys(value_node)
    elif isinstance(node, yaml.SequenceNode):
        for item_node in node.value:
            _check_no_duplicate_yaml_keys(item_node)


def parse_policy_yaml(content: str) -> PolicyDocument:
    """Parse and strictly validate a YAML policy string into a `PolicyDocument`."""
    if not isinstance(content, str) or not content.strip():
        raise PolicyLoadError("Policy YAML content must be a non-empty string.")

    try:
        stream_nodes: list[yaml.Node] = list(yaml.compose_all(content, Loader=yaml.SafeLoader))
    except yaml.YAMLError as exc:
        msg = f"Failed to parse policy YAML: {exc}"
        raise PolicyLoadError(msg) from exc

    if len(stream_nodes) != 1:
        msg = f"Expected a single YAML policy document, found {len(stream_nodes)}."
        raise PolicyLoadError(msg)

    _check_no_duplicate_yaml_keys(stream_nodes[0])

    try:
        raw_data: Any = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        msg = f"Failed to deserialize policy YAML: {exc}"
        raise PolicyLoadError(msg) from exc

    if not isinstance(raw_data, dict):
        raise PolicyValidationError("Policy YAML root must be a key-value mapping.")

    try:
        return PolicyDocument.model_validate(raw_data)
    except ValidationError as exc:
        msg = f"Policy schema validation failed: {exc}"
        raise PolicyValidationError(msg) from exc


def load_policy(path: Path | str) -> PolicyDocument:
    """Read, parse, and validate a YAML policy file from disk."""
    policy_path = Path(path)
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        msg = f"Unable to read policy file: {exc}"
        raise PolicyLoadError(msg) from exc

    return parse_policy_yaml(raw_text)


def parse_evaluator_fail_closed(content: str) -> PolicyEvaluator:
    """Build a `PolicyEngine` from YAML, falling back to `FailClosedPolicyEngine` on error."""
    from agentgate.policy import FailClosedPolicyEngine
    from agentgate.policy.engine import PolicyEngine

    try:
        return PolicyEngine.from_yaml(content)
    except PolicyError:
        return FailClosedPolicyEngine(
            reason="Denied because policy failed validation (fail-closed)."
        )


def load_evaluator_fail_closed(path: Path | str) -> PolicyEvaluator:
    """Load a `PolicyEngine` from file, falling back to `FailClosedPolicyEngine` on error."""
    from agentgate.policy import FailClosedPolicyEngine
    from agentgate.policy.engine import PolicyEngine

    try:
        return PolicyEngine.from_file(path)
    except PolicyError:
        return FailClosedPolicyEngine(
            reason="Denied because policy file could not be loaded (fail-closed)."
        )
