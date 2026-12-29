"""Deterministic, bounded redaction for audit argument previews.

The audit log stores a short human-readable preview of tool arguments. Tool
arguments are agent-controlled and may contain credentials, so the preview is
built defensively:

* values under sensitive-looking keys are replaced wholesale;
* well-known credential formats and high-entropy tokens are masked;
* every string, container, nesting level, and the final preview are bounded.

Only a bounded window of each string is scanned. When a string is cut, any
partial token at the cut is dropped so a secret straddling the boundary can
never leak a fragment that escaped pattern matching.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Callable, Mapping
from typing import Final

from agentgate.audit.exceptions import AuditSerializationError

Redactor = Callable[[str], str]
"""Optional extra redaction hook applied to every preview string."""

REDACTED: Final = "[REDACTED]"
TRUNCATION_MARKER: Final = "...[truncated]"

MAX_PREVIEW_CHARS: Final = 512
MIN_PREVIEW_CHARS: Final = 64
MAX_STRING_CHARS: Final = 64
MAX_KEY_CHARS: Final = 64
MAX_IDENTIFIER_CHARS: Final = 256
MAX_SCAN_CHARS: Final = 2048
MAX_CONTAINER_ITEMS: Final = 16
MAX_PREVIEW_DEPTH: Final = 4
MAX_SAFE_NUMBER: Final = 10**12

_SENSITIVE_KEY_RE: Final = re.compile(
    r"pass|pwd|secret|token|auth|credential|cookie|bearer|signature|session|jwt|otp|cert"
    r"|(?:api|private|access|secret|signing|encryption|master|client|account)key"
)

_SECRET_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    # PEM private keys (also matches a block cut off by the scan window).
    re.compile(
        r"-----BEGIN[A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END[A-Z0-9 ]*PRIVATE KEY-----|\Z)",
        re.DOTALL,
    ),
    # AWS access key IDs.
    re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b"),
    # GitHub tokens.
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    # Slack tokens.
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    # Google API keys.
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),
    # Stripe / OpenAI style secret keys.
    re.compile(r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{10,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    # JSON Web Tokens.
    re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"),
    # Authorization header schemes (Basic credentials have no minimum length, e.g. "Basic dTpw").
    re.compile(r"(?i)\bbasic\s+[A-Za-z0-9._~+/=-]{2,}"),
    re.compile(r"(?i)\b(?:bearer|token)\s+[A-Za-z0-9._~+/=-]{8,}"),
    # Credentials embedded in URL userinfo (scheme://user:password@host).
    re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
    # key=value / key: value assignments of credential-like keys.
    re.compile(
        r"(?i)\b(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth)"
        r"\s*[=:]\s*[^\s&;,]+"
    ),
    # Payment-card-like digit runs.
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),
)

_TOKEN_RE: Final = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_HEX_RE: Final = re.compile(r"[0-9a-fA-F]{32,}")
_TRAILING_TOKEN_RE: Final = re.compile(r"[A-Za-z0-9+/=_.-]+\Z")
_ENTROPY_THRESHOLD: Final = 3.5


def _shannon_entropy(token: str) -> float:
    counts = Counter(token)
    length = len(token)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def _looks_high_entropy(token: str) -> bool:
    """Heuristic for random-looking credentials (API keys, hex secrets, base64)."""
    if _HEX_RE.fullmatch(token):
        return True
    classes = sum(
        (
            any(c.islower() for c in token),
            any(c.isupper() for c in token),
            any(c.isdigit() for c in token),
        )
    )
    if classes < 2 or (classes == 2 and len(token) < 32):
        return False
    return _shannon_entropy(token) >= _ENTROPY_THRESHOLD


def _mask_high_entropy(match: re.Match[str]) -> str:
    token = match.group(0)
    return REDACTED if _looks_high_entropy(token) else token


def _apply_redactor(text: str, redactor: Redactor | None) -> str:
    if redactor is None:
        return text
    try:
        result = redactor(text)
    except Exception as exc:
        raise AuditSerializationError("custom audit redactor failed") from exc
    if not isinstance(result, str):
        raise AuditSerializationError("custom audit redactor must return a string")
    return result


def redact_text(
    text: str,
    *,
    max_chars: int = MAX_STRING_CHARS,
    entropy: bool = True,
    redactor: Redactor | None = None,
) -> str:
    """Mask credential-like content in ``text`` and bound its length.

    Args:
        text: Untrusted input string.
        max_chars: Maximum number of characters kept from the redacted text.
        entropy: Also mask high-entropy tokens (disable for correlation IDs).
        redactor: Optional extra redaction hook applied after built-in rules.
    """
    cut = len(text) > MAX_SCAN_CHARS
    window = text[:MAX_SCAN_CHARS]
    if cut:
        # Never keep a fragment of a token that straddles the scan boundary.
        window = _TRAILING_TOKEN_RE.sub("", window)
    for pattern in _SECRET_PATTERNS:
        window = pattern.sub(REDACTED, window)
    if entropy:
        window = _TOKEN_RE.sub(_mask_high_entropy, window)
    window = _apply_redactor(window, redactor)
    if cut or len(window) > max_chars:
        window = window[:max_chars] + TRUNCATION_MARKER
    return window


def is_sensitive_key(key: str) -> bool:
    """Return True if a key name suggests its value is a credential."""
    normalized = re.sub(r"[^a-z0-9]", "", key.lower())
    return _SENSITIVE_KEY_RE.search(normalized) is not None


def _put(target: dict[str, object], key: str, value: object) -> None:
    while key in target:
        key += "~"
    target[key] = value


def _preview_value(value: object, depth: int, redactor: Redactor | None) -> object:
    if isinstance(value, str):
        return redact_text(value, redactor=redactor)
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) < MAX_SAFE_NUMBER else REDACTED
    if isinstance(value, float):
        return value if math.isfinite(value) and abs(value) < MAX_SAFE_NUMBER else REDACTED
    if isinstance(value, Mapping | list | tuple) and depth >= MAX_PREVIEW_DEPTH:
        return "[...]"
    if isinstance(value, Mapping):
        out: dict[str, object] = {}
        for index, (raw_key, item) in enumerate(value.items()):
            if index >= MAX_CONTAINER_ITEMS:
                _put(out, "[...]", f"{len(value) - index} more")
                break
            key_text = str(raw_key)
            key = redact_text(key_text, max_chars=MAX_KEY_CHARS, redactor=redactor)
            if is_sensitive_key(key_text):
                _put(out, key, REDACTED)
            else:
                _put(out, key, _preview_value(item, depth + 1, redactor))
        return out
    if isinstance(value, list | tuple):
        items = [_preview_value(item, depth + 1, redactor) for item in value[:MAX_CONTAINER_ITEMS]]
        if len(value) > MAX_CONTAINER_ITEMS:
            items.append(f"[{len(value) - MAX_CONTAINER_ITEMS} more]")
        return items
    return f"<{type(value).__name__}>"


def build_args_preview(
    arguments: Mapping[str, object],
    *,
    max_chars: int = MAX_PREVIEW_CHARS,
    redactor: Redactor | None = None,
) -> str:
    """Build a bounded, redacted, deterministic JSON preview of tool arguments."""
    if max_chars < MIN_PREVIEW_CHARS:
        raise ValueError(f"max_chars must be >= {MIN_PREVIEW_CHARS}")
    preview = _preview_value(arguments, 0, redactor)
    text = json.dumps(preview, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    if len(text) > max_chars:
        text = text[: max_chars - len(TRUNCATION_MARKER)] + TRUNCATION_MARKER
    return text


def sanitize_identifier(value: str, *, redactor: Redactor | None = None) -> str:
    """Bound an identifier and mask explicit credential formats.

    High-entropy masking is disabled so random session/agent IDs stay usable
    for correlation.
    """
    return redact_text(value, max_chars=MAX_IDENTIFIER_CHARS, entropy=False, redactor=redactor)
