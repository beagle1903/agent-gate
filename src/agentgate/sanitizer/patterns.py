"""Deterministic secret detection patterns and Shannon entropy heuristics.

All regular expressions in this module are designed to avoid catastrophic
backtracking (ReDoS) on untrusted upstream tool outputs.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Final

REDACTED_PREFIX: Final = "[REDACTED:"
_ALREADY_REDACTED_RE: Final = re.compile(
    r"^(?:(?:bearer|token|basic)[ \t]+)?\[REDACTED(?::[a-z0-9_]+)?\]$",
    re.IGNORECASE,
)
_FOLLOWING_REDACTED_RE: Final = re.compile(r"^[ \t]+\[REDACTED(?::[a-z0-9_]+)?\]")
_AUTH_SCHEME_KEYWORDS: Final[frozenset[str]] = frozenset({"bearer", "basic", "token"})


def redaction_tag(secret_type: str) -> str:
    """Return the canonical deterministic redaction placeholder for ``secret_type``."""
    return f"[REDACTED:{secret_type}]"


@dataclass(frozen=True, slots=True)
class SecretPattern:
    """A named regex rule for deterministic credential redaction.

    When ``preserve_prefix`` is ``True``, the pattern must define:
    - group 1: key/prefix/separator (preserved)
    - group 2: optional opening quote (preserved)
    - group 3: secret value (replaced with ``[REDACTED:<name>]``)
    - group 4: optional closing quote (preserved)

    Otherwise the entire match is replaced with ``[REDACTED:<name>]``.
    """

    name: str
    pattern: re.Pattern[str]
    preserve_prefix: bool = False
    fullmatch_pattern: re.Pattern[str] | None = None

    def redact(self, text: str) -> str:
        """Apply this pattern deterministically to ``text``."""
        tag = redaction_tag(self.name)
        if not self.preserve_prefix:
            return self.pattern.sub(tag, text)

        def _replace(match: re.Match[str]) -> str:
            prefix = match.group(1)
            open_quote = match.group(2) or ""
            value = match.group(3)
            close_quote = match.group(4) or ""
            if not value or _ALREADY_REDACTED_RE.fullmatch(value.strip()):
                return match.group(0)
            return f"{prefix}{open_quote}{tag}{close_quote}"

        return self.pattern.sub(_replace, text)


def _assignment_pattern(key_alternation: str) -> re.Pattern[str]:
    """Build a linear-time key/value assignment regex supporting quoted and unquoted values.

    Handles:
    - ``key=value`` / ``key: value``
    - ``key="quoted value"`` / ``key='quoted value'`` (escape-aware for ``\\"`` / ``\\'``)
    - JSON/dict repr embedded in text: ``"key": "value"`` / ``'key': 'value'``
    - Already-redacted ``[REDACTED:...]`` values (preserving idempotency)
    """
    return re.compile(
        rf"(?i)(\b(?:{key_alternation})\b[\"']?[ \t]*[=:][ \t]*)"
        r'(?:(")((?:[^"\\\r\n]|\\[^\r\n])*)("|(?=\r|\n|\Z))'
        r"|(')((?:[^'\\\r\n]|\\[^\r\n])*)('|(?=\r|\n|\Z))"
        r"|()(\[REDACTED(?::[a-z0-9_]+)?\]|[^\s&;,\]\}\)\"'<>]+)())"
    )


class _AssignmentSecretPattern(SecretPattern):
    """Assignment pattern handling double-quoted, single-quoted, and unquoted values."""

    def redact(self, text: str) -> str:
        tag = redaction_tag(self.name)

        def _replace(match: re.Match[str]) -> str:
            prefix = match.group(1)
            if match.group(2) is not None:
                open_q, value, close_q = match.group(2), match.group(3), match.group(4)
            elif match.group(5) is not None:
                open_q, value, close_q = match.group(5), match.group(6), match.group(7)
            else:
                open_q, value, close_q = "", match.group(9), ""
                # Preserve already-redacted "Authorization: Bearer [REDACTED:...]" headers.
                if value.lower() in _AUTH_SCHEME_KEYWORDS and _FOLLOWING_REDACTED_RE.match(
                    text[match.end() :]
                ):
                    return match.group(0)

            if not value or _ALREADY_REDACTED_RE.fullmatch(value.strip()):
                return match.group(0)
            return f"{prefix}{open_q}{tag}{close_q}"

        return self.pattern.sub(_replace, text)


class _StandaloneBasicAuthPattern(SecretPattern):
    """Matches standalone ``Basic <base64>`` without false-positiving on English prose."""

    _PROSE_WORD_RE: Final = re.compile(r"^[A-Za-z][a-z]+$")

    def redact(self, text: str) -> str:
        tag = redaction_tag(self.name)

        def _replace(match: re.Match[str]) -> str:
            prefix = match.group(1)
            value = match.group(3)
            # Reject plain lowercase or TitleCase prose words (e.g. "Basic example").
            if self._PROSE_WORD_RE.fullmatch(value):
                return match.group(0)
            has_base64_signal = (
                "=" in value
                or "+" in value
                or "/" in value
                or any(c.isdigit() for c in value)
                or (any(c.islower() for c in value) and any(c.isupper() for c in value))
            )
            if not has_base64_signal:
                return match.group(0)
            return f"{prefix}{tag}"

        return self.pattern.sub(_replace, text)


def _build_assignment_rule(name: str, key_alternation: str) -> SecretPattern:
    """Create an assignment-based ``SecretPattern`` preserving key and quoting."""
    return _AssignmentSecretPattern(name=name, pattern=_assignment_pattern(key_alternation))


_PEM_RE: Final = re.compile(
    r"-----BEGIN[A-Z0-9 ]{0,40}PRIVATE KEY-----.*?(?:-----END[A-Z0-9 ]{0,40}PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_AWS_ACCESS_KEY_RE: Final = re.compile(
    r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}(?![A-Za-z0-9])"
)
_GITHUB_TOKEN_RE: Final = re.compile(
    r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9])"
)
_SLACK_TOKEN_RE: Final = re.compile(r"(?<![A-Za-z0-9])xox[abposr]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])")
_GOOGLE_API_KEY_RE: Final = re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{30,}(?![A-Za-z0-9])")
_STRIPE_KEY_RE: Final = re.compile(
    r"(?<![A-Za-z0-9])[rs]k_(?:live|test)_[0-9A-Za-z]{10,}(?![A-Za-z0-9])"
)
_OPENAI_KEY_RE: Final = re.compile(
    r"(?<![A-Za-z0-9])sk-(?:proj-|svcacct-|ant-api\d*-)?[A-Za-z0-9_-]{16,}(?![A-Za-z0-9])"
)
_JWT_RE: Final = re.compile(
    r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"
)

# Authorization headers explicitly carrying Bearer / Token / Basic credentials.
_AUTH_BEARER_HEADER_RE: Final = re.compile(
    r"(?i)(\bauthorization[\"']?[ \t]*[=:][ \t]*[\"']?(?:bearer|token)[ \t]+)()"
    r"([A-Za-z0-9._~+/=-]{4,})()"
)
_AUTH_BASIC_HEADER_RE: Final = re.compile(
    r"(?i)(\bauthorization[\"']?[ \t]*[=:][ \t]*[\"']?basic[ \t]+)()"
    r"([A-Za-z0-9._~+/=-]{2,})()"
)
_STANDALONE_BEARER_RE: Final = re.compile(r"(?i)(\bbearer[ \t]+)()([A-Za-z0-9._~+/=-]{6,})()")
_STANDALONE_BASIC_RE: Final = re.compile(r"(\bBasic[ \t]+)()([A-Za-z0-9+/=-]{4,})()")
_URL_CREDENTIALS_RE: Final = re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)")

_AWS_FIELD_ALTERNATION: Final = (
    r"aws[_-]?secret[_-]?access[_-]?key"
    r"|aws[_-]?secret[_-]?key"
    r"|secret[_-]?access[_-]?key"
    r"|secretaccesskey"
    r"|aws[_-]?session[_-]?token"
)

_GENERIC_FIELD_ALTERNATION: Final = (
    r"pass(?:word|wd|phrase)?"
    r"|pwd"
    r"|client[_-]?secret"
    r"|app[_-]?secret"
    r"|jwt[_-]?secret"
    r"|webhook[_-]?secret"
    r"|secret(?:[_-]?key)?"
    r"|api[_-]?key|apikey|x[_-]?api[_-]?key"
    r"|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key"
    r"|master[_-]?key|account[_-]?key|ssh[_-]?key"
    r"|access[_-]?token|refresh[_-]?token|auth[_-]?token|api[_-]?token"
    r"|session[_-]?token|id[_-]?token|csrf[_-]?token|oauth[_-]?token"
    r"|bearer[_-]?token|token"
    r"|authorization|auth[_-]?header"
    r"|shared[_-]?access[_-]?signature"
    r"|connection[_-]?string"
    r"|cookie|set[_-]?cookie"
    r"|credentials?"
)

# Ordered from most specific to most general for deterministic labeling.
DEFAULT_SECRET_PATTERNS: Final[tuple[SecretPattern, ...]] = (
    SecretPattern(name="pem_private_key", pattern=_PEM_RE, fullmatch_pattern=_PEM_RE),
    SecretPattern(
        name="aws_access_key",
        pattern=_AWS_ACCESS_KEY_RE,
        fullmatch_pattern=_AWS_ACCESS_KEY_RE,
    ),
    _build_assignment_rule("aws_secret_key", _AWS_FIELD_ALTERNATION),
    SecretPattern(
        name="github_token",
        pattern=_GITHUB_TOKEN_RE,
        fullmatch_pattern=_GITHUB_TOKEN_RE,
    ),
    SecretPattern(
        name="slack_token",
        pattern=_SLACK_TOKEN_RE,
        fullmatch_pattern=_SLACK_TOKEN_RE,
    ),
    SecretPattern(
        name="google_api_key",
        pattern=_GOOGLE_API_KEY_RE,
        fullmatch_pattern=_GOOGLE_API_KEY_RE,
    ),
    SecretPattern(
        name="stripe_key",
        pattern=_STRIPE_KEY_RE,
        fullmatch_pattern=_STRIPE_KEY_RE,
    ),
    SecretPattern(
        name="openai_key",
        pattern=_OPENAI_KEY_RE,
        fullmatch_pattern=_OPENAI_KEY_RE,
    ),
    SecretPattern(name="jwt", pattern=_JWT_RE, fullmatch_pattern=_JWT_RE),
    SecretPattern(name="bearer_token", pattern=_AUTH_BEARER_HEADER_RE, preserve_prefix=True),
    SecretPattern(name="basic_auth", pattern=_AUTH_BASIC_HEADER_RE, preserve_prefix=True),
    SecretPattern(name="bearer_token", pattern=_STANDALONE_BEARER_RE, preserve_prefix=True),
    _StandaloneBasicAuthPattern(
        name="basic_auth",
        pattern=_STANDALONE_BASIC_RE,
        preserve_prefix=True,
    ),
    SecretPattern(name="url_credentials", pattern=_URL_CREDENTIALS_RE),
    _build_assignment_rule("generic_secret", _GENERIC_FIELD_ALTERNATION),
)

# Patterns that identify a standalone string value as a specific credential type.
_STANDALONE_PATTERNS: Final[tuple[SecretPattern, ...]] = tuple(
    p for p in DEFAULT_SECRET_PATTERNS if p.fullmatch_pattern is not None
)

# Segment-aware sensitive JSON key detection (avoids false positives on "author", "max_tokens").
_CAMEL_BOUNDARY_RE: Final = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_KEY_SPLIT_RE: Final = re.compile(r"[^a-zA-Z0-9]+")

_SENSITIVE_SINGLE_SEGMENTS: Final[frozenset[str]] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "secrets",
        "token",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "creds",
        "cookie",
        "cookies",
        "bearer",
        "jwt",
        "otp",
        "totp",
        "apikey",
        "privatekey",
        "accesskey",
        "secretkey",
        "signingkey",
        "encryptionkey",
        "masterkey",
        "clientkey",
        "accountkey",
        "clientsecret",
        "appsecret",
        "sessiontoken",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "apitoken",
        "connectionstring",
        "dsn",
    }
)

_SENSITIVE_KEY_QUALIFIERS: Final[frozenset[str]] = frozenset(
    {
        "api",
        "private",
        "access",
        "secret",
        "signing",
        "encryption",
        "master",
        "client",
        "account",
        "ssh",
        "pgp",
        "gpg",
        "aws",
        "session",
        "auth",
        "webhook",
        "hmac",
    }
)

_SENSITIVE_TOKEN_NON_SECRETS: Final[frozenset[str]] = frozenset(
    {
        "count",
        "counts",
        "limit",
        "limits",
        "max",
        "min",
        "total",
        "prompt",
        "completion",
        "input",
        "output",
        "usage",
        "budget",
        "rate",
        "window",
        "price",
        "cost",
        "size",
        "length",
    }
)

# High-entropy token matching and false-positive filters.
_UUID_RE: Final = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE: Final = re.compile(r"^[0-9a-fA-F]{32,}$")
_CAMEL_OR_PASCAL_RE: Final = re.compile(r"^[a-z]*(?:[A-Z][a-z]{2,})+[0-9]{0,4}$")
_LOWER_SLUG_RE: Final = re.compile(r"^[a-z][a-z0-9]*(?:[_-][a-z0-9]+){2,}$")
_UPPER_SLUG_RE: Final = re.compile(r"^[A-Z][A-Z0-9]*(?:[_-][A-Z0-9]+){2,}$")
_PATH_SEGMENT_RE: Final = re.compile(r"^[a-z0-9._-]+$")
_CANDIDATE_TOKEN_RE: Final = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_TRAILING_TOKEN_CHARS: Final[frozenset[str]] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_.-"
)


def shannon_entropy(token: str) -> float:
    """Compute Shannon entropy (bits per character) of ``token``."""
    if not token:
        return 0.0
    counts = Counter(token)
    length = len(token)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def is_sensitive_key(key: str) -> bool:
    """Return ``True`` if a structured payload key name indicates credential data.

    Uses camelCase and delimiter segmentation to avoid false positives on benign
    keys such as ``author``, ``compass``, or ``max_tokens``.
    """
    expanded = _CAMEL_BOUNDARY_RE.sub("_", key)
    segments = [seg.lower() for seg in _KEY_SPLIT_RE.split(expanded) if seg]
    if not segments:
        return False

    segment_set = set(segments)

    # Exempt pure token-accounting keys like "token_count" or "max_token_limit".
    if "token" in segment_set and (segment_set & _SENSITIVE_TOKEN_NON_SECRETS):
        if not (segment_set & (_SENSITIVE_SINGLE_SEGMENTS - {"token"})):
            return False

    if segment_set & _SENSITIVE_SINGLE_SEGMENTS:
        return True

    if "key" in segment_set and (segment_set & _SENSITIVE_KEY_QUALIFIERS):
        return True

    if "signature" in segment_set and (
        segment_set & {"hmac", "shared", "webhook", "auth", "x", "aws"}
    ):
        return True

    return "connection" in segment_set and "string" in segment_set


def classify_standalone_secret(
    value: str,
    *,
    extra_patterns: tuple[SecretPattern, ...] = (),
) -> str | None:
    """Return a specific secret type label if ``value`` is a known standalone secret."""
    stripped = value.strip()
    if not stripped:
        return None
    for pattern in (*_STANDALONE_PATTERNS, *extra_patterns):
        target = pattern.fullmatch_pattern or pattern.pattern
        if not pattern.preserve_prefix and target.fullmatch(stripped):
            return pattern.name
    return None


def looks_high_entropy(
    token: str,
    *,
    min_length: int = 20,
    entropy_threshold: float = 3.8,
    hex_entropy_threshold: float = 3.0,
) -> bool:
    """Return ``True`` if ``token`` looks like a high-entropy random secret.

    Minimizes false positives on UUIDs, normal prose, camelCase/PascalCase
    identifiers, and lowercase/uppercase snake/kebab-case slugs.
    """
    if len(token) < min_length:
        return False
    if _UUID_RE.fullmatch(token):
        return False

    if _HEX_RE.fullmatch(token):
        has_digit = any(c.isdigit() for c in token)
        has_alpha = any(c.isalpha() for c in token)
        if not (has_digit and has_alpha):
            return False
        return shannon_entropy(token) >= hex_entropy_threshold

    if _CAMEL_OR_PASCAL_RE.fullmatch(token):
        return False
    if _LOWER_SLUG_RE.fullmatch(token) or _UPPER_SLUG_RE.fullmatch(token):
        return False

    has_lower = any(c.islower() for c in token)
    has_upper = any(c.isupper() for c in token)
    has_digit = any(c.isdigit() for c in token)
    has_b64_sym = any(c in "+/=" for c in token)
    classes = sum((has_lower, has_upper, has_digit, has_b64_sym))

    # Require mixed character classes to separate random secrets from words/identifiers.
    if classes < 2:
        return False
    if len(token) < 32 and classes < 3:
        return False
    if not (has_digit or has_b64_sym):
        # Purely alphabetic mixed-case strings require higher entropy to be flagged.
        return shannon_entropy(token) >= max(entropy_threshold + 0.4, 4.2)

    return shannon_entropy(token) >= entropy_threshold


def _looks_like_path_token(token: str, preceding_text: str) -> bool:
    """Return ``True`` if a ``/``-containing candidate resembles a URL or filesystem path."""
    if "/" not in token:
        return False
    if token.startswith("/") or preceding_text.endswith("://"):
        return True
    parts = [p for p in token.split("/") if p]
    if len(parts) < 2:
        return True
    # If at least half the segments look like normal lowercase path segments, treat as path.
    path_like = sum(1 for part in parts if _PATH_SEGMENT_RE.fullmatch(part) and len(part) < 24)
    return path_like >= max(1, len(parts) // 2)


def redact_high_entropy_tokens(
    text: str,
    *,
    min_length: int = 20,
    entropy_threshold: float = 3.8,
    hex_entropy_threshold: float = 3.0,
) -> str:
    """Mask high-entropy secret-like tokens in ``text`` as ``[REDACTED:high_entropy]``."""
    tag = redaction_tag("high_entropy")

    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        start = match.start()

        # Skip text inside an existing [REDACTED:...] placeholder.
        if start > 0 and text[start - 1] == ":":
            prefix_start = max(0, start - len(REDACTED_PREFIX))
            if text[prefix_start:start] == REDACTED_PREFIX:
                return token

        preceding = text[max(0, start - 3) : start]
        if _looks_like_path_token(token, preceding):
            # Evaluate each slash-delimited segment independently so secrets
            # embedded inside a URL path are still redacted while benign paths pass.
            segments = token.split("/")
            updated = [
                tag
                if looks_high_entropy(
                    seg,
                    min_length=min_length,
                    entropy_threshold=entropy_threshold,
                    hex_entropy_threshold=hex_entropy_threshold,
                )
                else seg
                for seg in segments
            ]
            return "/".join(updated)

        if looks_high_entropy(
            token,
            min_length=min_length,
            entropy_threshold=entropy_threshold,
            hex_entropy_threshold=hex_entropy_threshold,
        ):
            return tag
        return token

    return _CANDIDATE_TOKEN_RE.sub(_replace, text)


def strip_trailing_partial_token(text: str) -> str:
    """Remove a trailing token fragment in linear time when an oversized input is cut."""
    end = len(text)
    while end > 0 and text[end - 1] in _TRAILING_TOKEN_CHARS:
        end -= 1
    return text[:end]
