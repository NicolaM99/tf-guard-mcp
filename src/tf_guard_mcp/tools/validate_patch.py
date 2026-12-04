"""MCP Tool 3: Isolated sandbox validator for proposed Terraform patches."""

from __future__ import annotations

from pydantic import ValidationError

from tf_guard_mcp.config import get_logger
from tf_guard_mcp.core.runner import TerraformRunner
from tf_guard_mcp.core.sandbox import validate_patch_in_sandbox
from tf_guard_mcp.models.patch import PatchProposal, ValidationResult

logger = get_logger(__name__)


async def validate_patch(
    working_dir: str,
    unified_diff: str,
    *,
    run_plan: bool = False,
    state_fixture_path: str | None = None,
    runner: TerraformRunner | None = None,
) -> ValidationResult:
    """Validate a proposed ``.tf`` unified diff inside an isolated temporary directory.

    Copies Terraform configuration into a temporary sandbox, applies the patch without
    touching the real workspace, runs ``terraform init -backend=false`` and
    ``terraform validate -json``, and optionally runs ``terraform plan -lock=false``.
    """
    active_runner = runner or TerraformRunner()
    try:
        proposal = PatchProposal(
            working_dir=working_dir,
            unified_diff=unified_diff,
            run_plan=run_plan,
            state_fixture_path=state_fixture_path,
        )
    except ValidationError as exc:
        logger.warning("validate_patch_invalid_input", error=str(exc))
        return ValidationResult(valid=False, error=f"Invalid patch proposal: {exc}")

    return await validate_patch_in_sandbox(proposal, active_runner)
