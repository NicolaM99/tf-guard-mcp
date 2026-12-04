"""MCP Tool 1: Deterministic Terraform drift scanner."""

from __future__ import annotations

from tf_guard_mcp.config import get_logger
from tf_guard_mcp.core.parser import PlanParseError, parse_drift_report
from tf_guard_mcp.core.runner import (
    TerraformRunner,
    TerraformRunnerError,
    resolve_safe_path,
)
from tf_guard_mcp.models.drift import DriftReport, DriftSummary

logger = get_logger(__name__)


def _empty_summary() -> DriftSummary:
    return DriftSummary(
        total_resources=0,
        create_count=0,
        update_count=0,
        delete_count=0,
        replace_count=0,
        no_op_count=0,
        has_drift=False,
        highest_severity=None,
    )


async def scan_drift(
    working_dir: str,
    *,
    plan_json_path: str | None = None,
    include_no_op: bool = False,
    runner: TerraformRunner | None = None,
) -> DriftReport:
    """Inspect Terraform infrastructure drift deterministically without mutating state.

    When ``plan_json_path`` is provided, parses that pre-generated ``terraform show -json``
    file directly (validated against the configured workspace root). Otherwise executes
    ``terraform plan -detailed-exitcode -lock=false`` followed by ``terraform show -json``.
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
            raw_json = resolved_plan.read_text(encoding="utf-8")
        else:
            raw_json = await active_runner.plan_json(resolved_dir)

        return parse_drift_report(
            raw_json,
            working_dir=str(resolved_dir),
            include_no_op=include_no_op,
        )
    except (TerraformRunnerError, PlanParseError, OSError) as exc:
        logger.warning("scan_drift_failed", working_dir=working_dir, error=str(exc))
        return DriftReport(
            working_dir=working_dir,
            summary=_empty_summary(),
            error=str(exc),
        )
