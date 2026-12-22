"""Runtime configuration and stderr-only structured logging for tf-guard-mcp."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Literal, TextIO, cast

import structlog
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

if TYPE_CHECKING:
    from structlog.typing import FilteringBoundLogger


class Settings(BaseSettings):
    """Application settings loaded from environment variables with ``TF_GUARD_`` prefix."""

    model_config = SettingsConfigDict(
        env_prefix="TF_GUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    workspace_root: Path = Field(
        default_factory=lambda: Path.cwd().resolve(),
        description="Root directory within which Terraform operations are permitted.",
    )
    terraform_binary: str = Field(
        default="terraform",
        min_length=1,
        description="Name or absolute path of the Terraform CLI executable.",
    )
    command_timeout_seconds: float = Field(
        default=120.0,
        gt=0.0,
        le=600.0,
        description="Maximum execution time in seconds for any Terraform subprocess.",
    )
    max_output_bytes: int = Field(
        default=10 * 1024 * 1024,
        ge=1024,
        le=100 * 1024 * 1024,
        description="Maximum bytes captured from a Terraform subprocess stream or plan JSON file.",
    )
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO",
        description="Structured logging verbosity emitted strictly to stderr.",
    )
    transport: Literal["stdio", "sse"] = Field(
        default="stdio",
        description="MCP transport protocol (stdio primary, optional sse).",
    )

    @field_validator("workspace_root", mode="after")
    @classmethod
    def _resolve_workspace_root(cls, value: Path) -> Path:
        """Normalize workspace_root to an absolute resolved path."""
        return value.expanduser().resolve()


class _DynamicStderr:
    """Zero-allocation proxy stream that always delegates to the active ``sys.stderr``."""

    __slots__ = ("__weakref__",)

    def write(self, data: str) -> int:
        return sys.stderr.write(data)

    def flush(self) -> None:
        sys.stderr.flush()


def configure_logging(log_level: str = "INFO") -> None:
    """Configure structlog to emit JSON logs exclusively to ``sys.stderr``.

    Writing any non-JSON-RPC output to ``sys.stdout`` corrupts the MCP stdio
    transport, so all log processors and stdlib handlers are strictly bound
    to ``sys.stderr``.
    """
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)
    stderr_stream = cast("TextIO", _DynamicStderr())

    logging.basicConfig(
        format="%(message)s",
        stream=stderr_stream,
        level=numeric_level,
        force=True,
    )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric_level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(file=stderr_stream),
        cache_logger_on_first_use=False,
    )


def get_logger(name: str) -> FilteringBoundLogger:
    """Return a typed structlog logger bound with its module name."""
    logger: FilteringBoundLogger = structlog.get_logger(logger_name=name)
    return logger
