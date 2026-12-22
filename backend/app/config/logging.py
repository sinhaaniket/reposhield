"""Structured JSON logging with secret redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

# Patterns that must never appear unmasked in logs.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # MongoDB connection strings with credentials
    (re.compile(r"(mongodb(?:\+srv)?://[^:\s/]+:)([^@\s]+)(@)", re.IGNORECASE), r"\1***REDACTED***\3"),
    # Generic Google / Gemini API keys
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "***REDACTED_GOOGLE_KEY***"),
    (re.compile(r"\bAQ\.[0-9A-Za-z_\-.]{20,}\b"), "***REDACTED_API_KEY***"),
    # GitHub tokens
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b"), "***REDACTED_GH_TOKEN***"),
    (re.compile(r"\bgithub_pat_[0-9A-Za-z_]{20,}\b"), "***REDACTED_GH_PAT***"),
    # AWS access keys
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "***REDACTED_AWS_KEY***"),
    # Private key blocks
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "***REDACTED_PRIVATE_KEY***"),
    # Bearer / Authorization headers
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1***REDACTED***"),
    # Generic key=value secret assignments
    (re.compile(r"((?:api[_-]?key|token|password|secret|mongodb_uri)\s*[=:]\s*['\"]?)([^'\"\s,;}{]+)", re.IGNORECASE), r"\1***REDACTED***"),
)

_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "api_key",
        "gemini_api_key",
        "github_token",
        "mongodb_uri",
        "password",
        "secret",
        "token",
        "authorization",
        "match",
        "raw_secret",
    }
)


def redact_secrets(value: Any) -> Any:
    """Recursively scrub secrets from strings, dicts, and lists."""
    if isinstance(value, str):
        redacted = value
        for pattern, replacement in _SECRET_PATTERNS:
            redacted = pattern.sub(replacement, redacted)
        return redacted
    if isinstance(value, dict):
        return {
            k: ("***REDACTED***" if str(k).lower() in _SENSITIVE_FIELD_NAMES else redact_secrets(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_secrets(item) for item in value]
    return value


class StructuredJsonFormatter(logging.Formatter):
    """Emits single-line JSON log records with secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
        }
        extra_fields = getattr(record, "structured", None)
        if isinstance(extra_fields, dict):
            payload.update(redact_secrets(extra_fields))
        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))
        return json.dumps(payload, default=str, ensure_ascii=True)


def configure_logging(level: str = "INFO") -> None:
    """Configure root logging once with structured JSON output on stderr."""
    root = logging.getLogger()
    root.setLevel(level.upper())

    # Replace existing RepoShield handlers without stacking duplicates.
    for handler in list(root.handlers):
        if getattr(handler, "_reposhield_handler", False):
            root.removeHandler(handler)

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(StructuredJsonFormatter())
    handler._reposhield_handler = True  # type: ignore[attr-defined]
    root.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)


def log_event(logger: logging.Logger, level: int, message: str, **fields: Any) -> None:
    logger.log(level, message, extra={"structured": fields})
