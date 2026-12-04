"""Unit tests for configuration and stderr-only logging isolation."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from pydantic import ValidationError

from tf_guard_mcp.config import Settings, configure_logging, get_logger

if TYPE_CHECKING:
    from pathlib import Path


def test_settings_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify default settings resolve workspace_root and apply safe defaults."""
    monkeypatch.chdir(tmp_path)
    settings = Settings()
    assert settings.workspace_root == tmp_path.resolve()
    assert settings.terraform_binary == "terraform"
    assert settings.command_timeout_seconds == 120.0
    assert settings.transport == "stdio"


def test_settings_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify TF_GUARD_ environment variables override defaults."""
    monkeypatch.setenv("TF_GUARD_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("TF_GUARD_COMMAND_TIMEOUT_SECONDS", "45.5")
    monkeypatch.setenv("TF_GUARD_LOG_LEVEL", "DEBUG")
    settings = Settings()
    assert settings.workspace_root == tmp_path.resolve()
    assert settings.command_timeout_seconds == 45.5
    assert settings.log_level == "DEBUG"


def test_settings_invalid_timeout() -> None:
    """Reject non-positive or excessive timeouts."""
    with pytest.raises(ValidationError):
        Settings(command_timeout_seconds=0.0)
    with pytest.raises(ValidationError):
        Settings(command_timeout_seconds=999.0)


def test_logging_writes_strictly_to_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify structlog emits valid JSON to stderr and zero bytes to stdout."""
    configure_logging("INFO")
    logger = get_logger("test.isolation")
    logger.info("bootstrap_check", component="config")

    captured = capsys.readouterr()
    assert captured.out == ""
    lines = [line for line in captured.err.splitlines() if line.strip()]
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["event"] == "bootstrap_check"
    assert payload["component"] == "config"
