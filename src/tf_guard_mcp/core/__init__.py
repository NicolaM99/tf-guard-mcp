"""Core deterministic Terraform execution, parsing, auditing, and sandbox engine."""

from __future__ import annotations

from tf_guard_mcp.core.auditor import POLICY_RULES, audit_planned_resources
from tf_guard_mcp.core.parser import (
    KNOWN_AFTER_APPLY,
    PlannedResourceSnapshot,
    PlanParseError,
    extract_planned_resources,
    normalize_actions,
    parse_drift_report,
    redact_sensitive,
)
from tf_guard_mcp.core.runner import (
    ALLOWED_SUBCOMMANDS,
    FORBIDDEN_FLAGS,
    FORBIDDEN_SUBCOMMANDS,
    CommandResult,
    ForbiddenCommandError,
    PathTraversalError,
    TerraformBinaryNotFoundError,
    TerraformExecutionError,
    TerraformRunner,
    TerraformRunnerError,
    TerraformTimeoutError,
    read_bounded_file,
    resolve_safe_path,
)
from tf_guard_mcp.core.sandbox import (
    PatchApplicationError,
    apply_unified_diff,
    parse_unified_diff,
    validate_patch_in_sandbox,
)

__all__ = [
    "ALLOWED_SUBCOMMANDS",
    "FORBIDDEN_FLAGS",
    "FORBIDDEN_SUBCOMMANDS",
    "KNOWN_AFTER_APPLY",
    "POLICY_RULES",
    "CommandResult",
    "ForbiddenCommandError",
    "PatchApplicationError",
    "PathTraversalError",
    "PlanParseError",
    "PlannedResourceSnapshot",
    "TerraformBinaryNotFoundError",
    "TerraformExecutionError",
    "TerraformRunner",
    "TerraformRunnerError",
    "TerraformTimeoutError",
    "apply_unified_diff",
    "audit_planned_resources",
    "extract_planned_resources",
    "normalize_actions",
    "parse_drift_report",
    "parse_unified_diff",
    "read_bounded_file",
    "redact_sensitive",
    "resolve_safe_path",
    "validate_patch_in_sandbox",
]
