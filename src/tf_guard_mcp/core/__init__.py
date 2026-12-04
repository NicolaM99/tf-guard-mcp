"""Core deterministic Terraform execution, parsing, auditing, and sandbox engine."""

from __future__ import annotations

from tf_guard_mcp.core.auditor import POLICY_RULES, audit_planned_resources
from tf_guard_mcp.core.parser import (
    PlannedResourceSnapshot,
    PlanParseError,
    extract_planned_resources,
    normalize_actions,
    parse_drift_report,
    redact_sensitive,
)
from tf_guard_mcp.core.runner import (
    ALLOWED_SUBCOMMANDS,
    FORBIDDEN_SUBCOMMANDS,
    CommandResult,
    ForbiddenCommandError,
    PathTraversalError,
    TerraformBinaryNotFoundError,
    TerraformExecutionError,
    TerraformRunner,
    TerraformRunnerError,
    TerraformTimeoutError,
    resolve_safe_path,
)

__all__ = [
    "ALLOWED_SUBCOMMANDS",
    "FORBIDDEN_SUBCOMMANDS",
    "POLICY_RULES",
    "CommandResult",
    "ForbiddenCommandError",
    "PathTraversalError",
    "PlanParseError",
    "PlannedResourceSnapshot",
    "TerraformBinaryNotFoundError",
    "TerraformExecutionError",
    "TerraformRunner",
    "TerraformRunnerError",
    "TerraformTimeoutError",
    "audit_planned_resources",
    "extract_planned_resources",
    "normalize_actions",
    "parse_drift_report",
    "redact_sensitive",
    "resolve_safe_path",
]
