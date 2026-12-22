"""Unit tests for SSRF protection, path containment, secret redaction, and safe env."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.config.logging import redact_secrets
from app.services.security import (
    SecurityValidationError,
    build_minimal_env,
    safe_join,
    validate_github_url,
)


class TestGitHubUrlValidation:
    def test_valid_https_url(self):
        url, owner, repo = validate_github_url("https://github.com/fastapi/fastapi", resolve_dns=False)
        assert url == "https://github.com/fastapi/fastapi"
        assert owner == "fastapi"
        assert repo == "fastapi"

    def test_strips_dot_git_suffix(self):
        url, owner, repo = validate_github_url("https://github.com/pallets/flask.git", resolve_dns=False)
        assert url == "https://github.com/pallets/flask"
        assert repo == "flask"

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://github.com/owner/repo",
            "https://evil.com/owner/repo",
            "https://127.0.0.1/owner/repo",
            "https://169.254.169.254/latest/meta-data",
            "https://user:pass@github.com/owner/repo",
            "https://github.com:8443/owner/repo",
            "https://github.com/owner/repo?token=abc",
            "https://github.com/owner/repo/extra",
            "https://github.com/../secret",
            "file:///etc/passwd",
        ],
    )
    def test_rejects_unsafe_urls(self, bad_url: str):
        with pytest.raises(SecurityValidationError):
            validate_github_url(bad_url, resolve_dns=False)


class TestPathAndEnvSecurity:
    def test_safe_join_allows_child(self, tmp_path: Path):
        target = safe_join(tmp_path, "sub/file.py")
        assert target == (tmp_path / "sub" / "file.py").resolve()

    def test_safe_join_blocks_traversal(self, tmp_path: Path):
        with pytest.raises(SecurityValidationError):
            safe_join(tmp_path, "../outside.txt")

    def test_minimal_env_excludes_secrets(self, monkeypatch):
        monkeypatch.setenv("GEMINI_API_KEY", "super-secret-value")
        monkeypatch.setenv("MONGODB_URI", "mongodb+srv://user:pass@cluster.example.net")
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret")
        env = build_minimal_env()
        assert "GEMINI_API_KEY" not in env
        assert "MONGODB_URI" not in env
        assert "GITHUB_TOKEN" not in env
        assert env["GIT_TERMINAL_PROMPT"] == "0"


class TestSecretRedaction:
    def test_redacts_mongo_and_keys(self):
        sample = {
            "msg": "Connected to mongodb+srv://admin:s3cr3tPass@cluster0.mongodb.net/db with AIzaSyDUMMYKEYVALUE1234567890",
            "api_key": "AQ.ExampleSecretKeyValueThatShouldBeMasked12345",
        }
        redacted = redact_secrets(sample)
        assert "s3cr3tPass" not in redacted["msg"]
        assert "AIzaSyDUMMYKEYVALUE1234567890" not in redacted["msg"]
        assert redacted["api_key"] == "***REDACTED***"
