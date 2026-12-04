"""Frozen Pydantic v2 domain models for deterministic Terraform security auditing."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from tf_guard_mcp.models.drift import Severity


class PolicyCategory(StrEnum):
    """High-level security policy domains evaluated by the static auditor."""

    IAM = "iam"
    NETWORK = "network"
    STORAGE = "storage"
    ENCRYPTION = "encryption"
    RESILIENCE = "resilience"


class PolicyRule(BaseModel):
    """Immutable metadata describing a deterministic static security rule."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(
        ..., min_length=1, description="Stable rule identifier (e.g. TFG-IAM-001)."
    )
    title: str = Field(..., min_length=1, description="Short human-readable rule title.")
    category: PolicyCategory
    severity: Severity
    description: str = Field(..., min_length=1)
    remediation: str = Field(..., min_length=1)


class SecurityFinding(BaseModel):
    """Single deterministic policy violation detected in planned Terraform state."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    category: PolicyCategory
    severity: Severity
    resource_address: str = Field(..., min_length=1)
    resource_type: str = Field(..., min_length=1)
    attribute_path: str = Field(..., min_length=1)
    evidence: str = Field(
        ..., min_length=1, description="Sanitized snippet of the offending value."
    )
    remediation: str = Field(..., min_length=1)


class AuditSummary(BaseModel):
    """Aggregate counts and pass/fail verdict for a security audit."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    total_resources_audited: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    critical_count: int = Field(ge=0)
    high_count: int = Field(ge=0)
    medium_count: int = Field(ge=0)
    low_count: int = Field(ge=0)
    passed: bool = Field(
        description="True when zero CRITICAL or HIGH findings were detected.",
    )


class AuditReport(BaseModel):
    """Complete deterministic security audit report returned by audit_security."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    working_dir: str = Field(..., min_length=1)
    summary: AuditSummary
    findings: tuple[SecurityFinding, ...] = Field(default=())
    rules_evaluated: tuple[PolicyRule, ...] = Field(default=())
    error: str | None = Field(default=None)
