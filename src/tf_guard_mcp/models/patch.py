"""Frozen Pydantic v2 domain models for sandboxed Terraform patch validation."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from tf_guard_mcp.models.drift import DriftReport


class DiagnosticSeverity(StrEnum):
    """Terraform validation diagnostic severity."""

    ERROR = "error"
    WARNING = "warning"


class TerraformDiagnostic(BaseModel):
    """Structured diagnostic emitted by ``terraform validate -json`` or patch parser."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    severity: DiagnosticSeverity
    summary: str = Field(..., min_length=1)
    detail: str = Field(default="")
    filename: str | None = Field(default=None)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)


class PatchProposal(BaseModel):
    """Input contract for applying and validating a unified diff in a sandbox."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    working_dir: str = Field(
        ..., min_length=1, description="Workspace-relative or allowed absolute path."
    )
    unified_diff: str = Field(
        ..., min_length=1, description="Unified diff patch targeting .tf files."
    )
    run_plan: bool = Field(
        default=False,
        description="Run read-only terraform plan -lock=false if a state fixture is provided.",
    )
    state_fixture_path: str | None = Field(
        default=None,
        description="Optional local state file path copied into the isolated sandbox.",
    )


class ValidationResult(BaseModel):
    """Deterministic result of sandboxed patch application and Terraform validation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    valid: bool = Field(
        ..., description="True when patch applied cleanly and all requested checks passed."
    )
    init_succeeded: bool = Field(default=False)
    validate_succeeded: bool = Field(default=False)
    plan_succeeded: bool | None = Field(
        default=None,
        description="Boolean when run_plan=True, otherwise None.",
    )
    applied_files: tuple[str, ...] = Field(default=())
    diagnostics: tuple[TerraformDiagnostic, ...] = Field(default=())
    drift_report: DriftReport | None = Field(default=None)
    error: str | None = Field(default=None)
