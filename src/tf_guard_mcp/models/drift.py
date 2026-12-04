"""Frozen Pydantic v2 domain models for Terraform state drift inspection."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

REDACTED_SENSITIVE = "[REDACTED_SENSITIVE]"

type JsonPrimitive = str | int | float | bool | None
type JsonValue = JsonPrimitive | list[JsonValue] | dict[str, JsonValue]


class Severity(StrEnum):
    """Normalized severity levels shared across drift and security reports."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ChangeAction(StrEnum):
    """Deterministic Terraform resource change actions."""

    NO_OP = "no-op"
    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"
    REPLACE = "replace"


class AttributeDiff(BaseModel):
    """Single attribute-level change between before and after resource states."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(..., min_length=1, description="Dot-separated attribute path.")
    before: JsonValue = Field(
        default=None, description="Previous attribute value (redacted if sensitive)."
    )
    after: JsonValue = Field(
        default=None, description="Planned attribute value (redacted if sensitive)."
    )
    sensitive: bool = Field(
        default=False,
        description="Whether this attribute was flagged as sensitive by Terraform.",
    )


class ResourceDrift(BaseModel):
    """Deterministic drift entry for a single Terraform resource."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    address: str = Field(..., min_length=1, description="Full Terraform resource address.")
    module_address: str = Field(default="", description="Module address if nested, else empty.")
    resource_type: str = Field(
        ..., min_length=1, description="Terraform resource type (e.g. aws_s3_bucket)."
    )
    name: str = Field(..., min_length=1, description="Logical resource name.")
    provider_name: str = Field(default="", description="Provider source identifier.")
    action: ChangeAction = Field(..., description="Normalized Terraform action.")
    severity: Severity = Field(..., description="Deterministic operational risk severity.")
    attribute_diffs: tuple[AttributeDiff, ...] = Field(
        default=(),
        description="Sorted attribute-level differences with sensitive values redacted.",
    )
    has_sensitive_changes: bool = Field(
        default=False,
        description="True if any before/after attribute was masked as sensitive.",
    )


class DriftSummary(BaseModel):
    """Aggregate counts and status for a Terraform drift report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    total_resources: int = Field(ge=0)
    create_count: int = Field(ge=0)
    update_count: int = Field(ge=0)
    delete_count: int = Field(ge=0)
    replace_count: int = Field(ge=0)
    no_op_count: int = Field(ge=0)
    has_drift: bool
    highest_severity: Severity | None = None


class DriftReport(BaseModel):
    """Complete deterministic drift report returned by the scan_drift tool."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    working_dir: str = Field(..., min_length=1)
    terraform_version: str = Field(default="")
    format_version: str = Field(default="")
    summary: DriftSummary
    resources: tuple[ResourceDrift, ...] = Field(default=())
    error: str | None = Field(
        default=None,
        description="Actionable error message when drift inspection could not complete.",
    )
