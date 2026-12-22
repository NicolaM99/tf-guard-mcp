"""MCP Tool 2: Deterministic Terraform security & least-privilege auditor."""

from __future__ import annotations

from tf_guard_mcp.config import get_logger
from tf_guard_mcp.core.auditor import POLICY_RULES, audit_planned_resources
from tf_guard_mcp.core.parser import PlanParseError, extract_planned_resources
from tf_guard_mcp.core.runner import (
    TerraformRunner,
    TerraformRunnerError,
    read_bounded_file,
    resolve_safe_path,
)
from tf_guard_mcp.models.drift import Severity
from tf_guard_mcp.models.security import AuditReport, AuditSummary

logger = get_logger(__name__)


def _empty_audit_summary() -> AuditSummary:
    return AuditSummary(
        total_resources_audited=0,
        total_findings=0,
        critical_count=0,
        high_count=0,
        medium_count=0,
        low_count=0,
        passed=False,
    )


async def audit_security(
    working_dir: str,
    *,
    plan_json_path: str | None = None,
    min_severity: Severity = Severity.LOW,
    runner: TerraformRunner | None = None,
) -> AuditReport:
    """Audit planned Terraform resources against deterministic security policies.

    Evaluates IAM wildcard actions/resources/principals (including GCP ``allUsers``),
    public ``0.0.0.0/0`` ingress rules across AWS/GCP/Azure, public storage bucket
    exposure, encryption at rest, and database deletion protection.
    """
    active_runner = runner or TerraformRunner()
    workspace_root = active_runner.settings.workspace_root

    try:
        resolved_dir = resolve_safe_path(working_dir, workspace_root)
        if plan_json_path is not None:
            resolved_plan = resolve_safe_path(
                plan_json_path,
                workspace_root,
                must_exist=True,
                expect_dir=False,
            )
            raw_json = await read_bounded_file(
                resolved_plan,
                active_runner.settings.max_output_bytes,
            )
        else:
            raw_json = await active_runner.plan_json(resolved_dir)

        resources = extract_planned_resources(raw_json)
        return audit_planned_resources(
            resources,
            working_dir=str(resolved_dir),
            min_severity=min_severity,
        )
    except (TerraformRunnerError, PlanParseError, OSError) as exc:
        logger.warning("audit_security_failed", working_dir=working_dir, error=str(exc))
        return AuditReport(
            working_dir=working_dir or ".",
            summary=_empty_audit_summary(),
            rules_evaluated=POLICY_RULES,
            error=str(exc),
        )
