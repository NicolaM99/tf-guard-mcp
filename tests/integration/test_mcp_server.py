"""Integration tests exercising MCPServer tool registration, invocation, and stdout purity."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, patch

from tf_guard_mcp.config import Settings, configure_logging
from tf_guard_mcp.core.runner import CommandResult, TerraformRunner
from tf_guard_mcp.models.drift import REDACTED_SENSITIVE
from tf_guard_mcp.server import create_server

if TYPE_CHECKING:
    import pytest

FIXTURE_PLAN = Path(__file__).parent.parent / "fixtures" / "tfplan_drift_and_findings.json"
SAMPLE_WORKSPACE = Path(__file__).parent.parent / "fixtures" / "sample_workspace"


async def test_mcp_server_registers_three_read_only_tools(tmp_path: Path) -> None:
    server = create_server(Settings(workspace_root=tmp_path))
    tools = await server.list_tools()
    names = [t.name for t in tools]
    assert names == ["scan_drift", "audit_security", "validate_patch"]
    for tool in tools:
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False
        assert tool.annotations.open_world_hint is True


async def test_mcp_call_tool_scan_drift_and_audit_security(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    configure_logging("INFO")
    workspace = tmp_path / "infra"
    workspace.mkdir()
    plan_copy = workspace / "plan.json"
    shutil.copy2(FIXTURE_PLAN, plan_copy)

    server = create_server(Settings(workspace_root=tmp_path))

    drift_res = await server.call_tool(
        "scan_drift",
        {"working_dir": "infra", "plan_json_path": "infra/plan.json"},
    )
    assert drift_res.is_error is False
    drift_structured = drift_res.structured_content
    assert drift_structured is not None
    assert drift_structured["summary"]["has_drift"] is True
    assert drift_structured["summary"]["replace_count"] == 1
    assert "super-secret-db-password-123" not in json.dumps(drift_structured)
    assert REDACTED_SENSITIVE in json.dumps(drift_structured)

    audit_res = await server.call_tool(
        "audit_security",
        {"working_dir": "infra", "plan_json_path": "infra/plan.json", "min_severity": "high"},
    )
    assert audit_res.is_error is False
    audit_structured = audit_res.structured_content
    assert audit_structured is not None
    assert audit_structured["summary"]["passed"] is False
    assert audit_structured["summary"]["critical_count"] == 2
    assert audit_structured["summary"]["high_count"] == 4
    assert audit_structured["summary"]["medium_count"] == 0

    # Stdout MUST remain completely empty
    captured = capsys.readouterr()
    assert captured.out == ""


async def test_mcp_call_tool_validate_patch_and_traversal_guard(tmp_path: Path) -> None:
    workspace = tmp_path / "infra"
    workspace.mkdir()
    shutil.copy2(SAMPLE_WORKSPACE / "main.tf", workspace / "main.tf")

    runner = TerraformRunner(Settings(workspace_root=tmp_path))
    server = create_server(settings=runner.settings, runner=runner)

    diff = """--- a/main.tf
+++ b/main.tf
@@ -5,4 +5,4 @@
 resource "aws_s3_bucket" "logs" {
   bucket = "acme-app-logs"
-  acl    = "public-read"
+  acl    = "private"
 }
"""
    init_ok = CommandResult(
        args=("init", "-backend=false"),
        returncode=0,
        stdout="",
        stderr="",
        duration_seconds=0.01,
    )
    validate_ok = CommandResult(
        args=("validate", "-json"),
        returncode=0,
        stdout=json.dumps({"valid": True, "diagnostics": []}),
        stderr="",
        duration_seconds=0.01,
    )

    with patch.object(runner, "run", AsyncMock(side_effect=[init_ok, validate_ok])):
        res = await server.call_tool(
            "validate_patch",
            {"working_dir": "infra", "unified_diff": diff},
        )
    assert res.is_error is False
    structured = res.structured_content
    assert structured is not None
    assert structured["valid"] is True
    assert structured["applied_files"] == ["main.tf"]

    # Path traversal via scan_drift and audit_security returns structured error, not crash
    err_res = await server.call_tool(
        "scan_drift",
        {"working_dir": "../../etc"},
    )
    assert err_res.structured_content is not None
    assert err_res.structured_content["error"] is not None
    assert "outside" in err_res.structured_content["error"]

    audit_err = await server.call_tool(
        "audit_security",
        {"working_dir": "../../etc"},
    )
    assert audit_err.structured_content is not None
    assert audit_err.structured_content["error"] is not None
    assert "outside" in audit_err.structured_content["error"]
