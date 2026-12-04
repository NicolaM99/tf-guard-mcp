"""MCP server entrypoint registering deterministic Terraform guard tools."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Literal

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from tf_guard_mcp import __version__
from tf_guard_mcp.config import Settings, configure_logging, get_logger
from tf_guard_mcp.core.runner import TerraformRunner
from tf_guard_mcp.models.drift import DriftReport, Severity
from tf_guard_mcp.models.patch import ValidationResult  # noqa: TC001
from tf_guard_mcp.models.security import AuditReport  # noqa: TC001
from tf_guard_mcp.tools.audit_security import audit_security as _audit_security
from tf_guard_mcp.tools.scan_drift import scan_drift as _scan_drift
from tf_guard_mcp.tools.validate_patch import validate_patch as _validate_patch

logger = get_logger(__name__)

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


def create_server(
    settings: Settings | None = None,
    runner: TerraformRunner | None = None,
) -> MCPServer:
    """Build and configure the ``tf-guard-mcp`` MCPServer with all read-only tools."""
    active_settings = settings or Settings()
    active_runner = runner or TerraformRunner(active_settings)

    mcp = MCPServer(
        name="tf-guard-mcp",
        version=__version__,
        instructions=(
            "Read-only deterministic Terraform guard server. "
            "Use scan_drift to inspect planned/drifted resource changes with sensitive "
            "values redacted, audit_security to evaluate deterministic IAM/network/storage "
            "policies, and validate_patch to dry-run unified diffs in an isolated sandbox."
        ),
        log_level=active_settings.log_level,
    )

    @mcp.tool(
        name="scan_drift",
        description=(
            "Deterministically inspect Terraform resource drift and planned changes "
            "(create, update, delete, replace) with sensitive values masked as "
            "[REDACTED_SENSITIVE]. Read-only: never runs apply/destroy and always passes "
            "-lock=false. Optionally accepts a pre-generated plan_json_path."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def scan_drift_tool(
        working_dir: str,
        plan_json_path: str | None = None,
        include_no_op: bool = False,
    ) -> DriftReport:
        """Scan Terraform drift for ``working_dir`` or a pre-generated plan JSON file."""
        return await _scan_drift(
            working_dir=working_dir,
            plan_json_path=plan_json_path,
            include_no_op=include_no_op,
            runner=active_runner,
        )

    @mcp.tool(
        name="audit_security",
        description=(
            "Run deterministic static security & least-privilege checks on planned "
            "Terraform resources: IAM wildcard actions/resources, 0.0.0.0/0 public "
            "ingress, public storage buckets, missing encryption at rest, and missing "
            "database deletion protection. Read-only."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def audit_security_tool(
        working_dir: str,
        plan_json_path: str | None = None,
        min_severity: Literal["low", "medium", "high", "critical"] = "low",
    ) -> AuditReport:
        """Audit planned Terraform resources for deterministic security findings."""
        return await _audit_security(
            working_dir=working_dir,
            plan_json_path=plan_json_path,
            min_severity=Severity(min_severity),
            runner=active_runner,
        )

    @mcp.tool(
        name="validate_patch",
        description=(
            "Apply a proposed unified diff targeting .tf/.tf.json files inside an "
            "isolated temporary directory (never modifying the real workspace), then run "
            "terraform init -backend=false and terraform validate -json (plus optional "
            "read-only plan -lock=false when run_plan=true)."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def validate_patch_tool(
        working_dir: str,
        unified_diff: str,
        run_plan: bool = False,
        state_fixture_path: str | None = None,
    ) -> ValidationResult:
        """Validate a proposed Terraform unified diff in an isolated temporary sandbox."""
        return await _validate_patch(
            working_dir=working_dir,
            unified_diff=unified_diff,
            run_plan=run_plan,
            state_fixture_path=state_fixture_path,
            runner=active_runner,
        )

    return mcp


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tf-guard-mcp",
        description=(
            "Deterministic Terraform inspection, security auditing, and patch validation "
            "MCP server."
        ),
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "sse"),
        default=None,
        help="MCP transport protocol (defaults to TF_GUARD_TRANSPORT or 'stdio').",
    )
    parser.add_argument(
        "--workspace-root",
        type=Path,
        default=None,
        help="Allowed workspace root directory (defaults to TF_GUARD_WORKSPACE_ROOT or CWD).",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
        default=None,
        help="Structured log verbosity emitted strictly to stderr.",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint for launching the tf-guard-mcp server."""
    args = _build_arg_parser().parse_args(argv)
    base_settings = Settings()

    effective_settings = Settings(
        workspace_root=args.workspace_root or base_settings.workspace_root,
        terraform_binary=base_settings.terraform_binary,
        command_timeout_seconds=base_settings.command_timeout_seconds,
        max_output_bytes=base_settings.max_output_bytes,
        log_level=args.log_level or base_settings.log_level,
        transport=args.transport or base_settings.transport,
    )

    configure_logging(effective_settings.log_level)
    logger.info(
        "tf_guard_mcp_starting",
        version=__version__,
        transport=effective_settings.transport,
        workspace_root=str(effective_settings.workspace_root),
    )

    server = create_server(settings=effective_settings)
    server.run(transport=effective_settings.transport)


if __name__ == "__main__":
    main()
