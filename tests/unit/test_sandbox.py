"""Unit tests for the isolated temporary-directory Terraform patch sandbox."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from tf_guard_mcp.config import Settings
from tf_guard_mcp.core.runner import (
    CommandResult,
    TerraformBinaryNotFoundError,
    TerraformRunner,
)
from tf_guard_mcp.core.sandbox import (
    PatchApplicationError,
    apply_unified_diff,
    validate_patch_in_sandbox,
)
from tf_guard_mcp.models.patch import DiagnosticSeverity, PatchProposal

SAMPLE_WORKSPACE = Path(__file__).parent.parent / "fixtures" / "sample_workspace"
FIXTURE_PLAN = Path(__file__).parent.parent / "fixtures" / "tfplan_drift_and_findings.json"

VALID_DIFF = """--- a/main.tf
+++ b/main.tf
@@ -5,4 +5,4 @@
 resource "aws_s3_bucket" "logs" {
   bucket = "acme-app-logs"
-  acl    = "public-read"
+  acl    = "private"
 }
"""


def test_apply_unified_diff_modifies_tf_file_cleanly(tmp_path: Path) -> None:
    shutil.copy2(SAMPLE_WORKSPACE / "main.tf", tmp_path / "main.tf")
    applied = apply_unified_diff(tmp_path, VALID_DIFF)
    assert applied == ("main.tf",)
    updated = (tmp_path / "main.tf").read_text(encoding="utf-8")
    assert 'acl    = "private"' in updated
    assert "public-read" not in updated


def test_apply_unified_diff_creates_new_tf_file(tmp_path: Path) -> None:
    create_diff = """--- /dev/null
+++ b/variables.tf
@@ -0,0 +1,3 @@
+variable "env" {
+  type = string
+}
"""
    applied = apply_unified_diff(tmp_path, create_diff)
    assert applied == ("variables.tf",)
    assert 'variable "env"' in (tmp_path / "variables.tf").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "bad_diff",
    [
        "not a diff at all",
        "--- a/evil.sh\n+++ b/evil.sh\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        "--- a/../escape.tf\n+++ b/../escape.tf\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        "--- a/main.tf\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-a\n",
    ],
)
def test_apply_unified_diff_rejects_unsafe_or_malformed_patches(
    tmp_path: Path, bad_diff: str
) -> None:
    with pytest.raises(PatchApplicationError):
        apply_unified_diff(tmp_path, bad_diff)


async def test_validate_patch_in_sandbox_succeeds_without_mutating_workspace(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    orig_tf = (SAMPLE_WORKSPACE / "main.tf").read_text(encoding="utf-8")
    (workspace / "main.tf").write_text(orig_tf, encoding="utf-8")

    runner = TerraformRunner(Settings(workspace_root=tmp_path))
    init_ok = CommandResult(
        args=("init", "-backend=false"),
        returncode=0,
        stdout="Initialized",
        stderr="",
        duration_seconds=0.05,
    )
    validate_ok = CommandResult(
        args=("validate", "-json"),
        returncode=0,
        stdout=json.dumps({"valid": True, "diagnostics": []}),
        stderr="",
        duration_seconds=0.05,
    )

    proposal = PatchProposal(working_dir="ws", unified_diff=VALID_DIFF)
    with patch.object(runner, "run", AsyncMock(side_effect=[init_ok, validate_ok])):
        result = await validate_patch_in_sandbox(proposal, runner)

    assert result.valid is True
    assert result.init_succeeded is True
    assert result.validate_succeeded is True
    assert result.applied_files == ("main.tf",)
    # Real workspace MUST remain completely untouched
    assert (workspace / "main.tf").read_text(encoding="utf-8") == orig_tf


async def test_validate_patch_in_sandbox_reports_validate_diagnostics(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    shutil.copy2(SAMPLE_WORKSPACE / "main.tf", workspace / "main.tf")

    runner = TerraformRunner(Settings(workspace_root=tmp_path))
    init_ok = CommandResult(
        args=("init", "-backend=false"),
        returncode=0,
        stdout="",
        stderr="",
        duration_seconds=0.05,
    )
    validate_fail = CommandResult(
        args=("validate", "-json"),
        returncode=1,
        stdout=json.dumps(
            {
                "valid": False,
                "diagnostics": [
                    {
                        "severity": "error",
                        "summary": "Unsupported argument",
                        "detail": "An argument named 'acl' is not expected here.",
                        "range": {
                            "filename": "main.tf",
                            "start": {"line": 7},
                            "end": {"line": 7},
                        },
                    }
                ],
            }
        ),
        stderr="",
        duration_seconds=0.05,
    )

    proposal = PatchProposal(working_dir="ws", unified_diff=VALID_DIFF)
    with patch.object(runner, "run", AsyncMock(side_effect=[init_ok, validate_fail])):
        result = await validate_patch_in_sandbox(proposal, runner)

    assert result.valid is False
    assert result.init_succeeded is True
    assert result.validate_succeeded is False
    assert len(result.diagnostics) == 1
    assert result.diagnostics[0].severity == DiagnosticSeverity.ERROR
    assert result.diagnostics[0].line_start == 7


async def test_validate_patch_in_sandbox_with_plan_and_state_fixture(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    shutil.copy2(SAMPLE_WORKSPACE / "main.tf", workspace / "main.tf")
    state_file = tmp_path / "fixture.tfstate"
    state_file.write_text('{"version": 4, "resources": []}', encoding="utf-8")

    runner = TerraformRunner(Settings(workspace_root=tmp_path))
    init_ok = CommandResult(
        args=("init", "-backend=false"),
        returncode=0,
        stdout="",
        stderr="",
        duration_seconds=0.05,
    )
    validate_ok = CommandResult(
        args=("validate", "-json"),
        returncode=0,
        stdout=json.dumps({"valid": True, "diagnostics": []}),
        stderr="",
        duration_seconds=0.05,
    )
    plan_json = FIXTURE_PLAN.read_text(encoding="utf-8")

    proposal = PatchProposal(
        working_dir="ws",
        unified_diff=VALID_DIFF,
        run_plan=True,
        state_fixture_path="fixture.tfstate",
    )
    with (
        patch.object(runner, "run", AsyncMock(side_effect=[init_ok, validate_ok])),
        patch.object(runner, "plan_json", AsyncMock(return_value=plan_json)),
    ):
        result = await validate_patch_in_sandbox(proposal, runner)

    assert result.valid is True
    assert result.plan_succeeded is True
    assert result.drift_report is not None
    assert result.drift_report.summary.has_drift is True


async def test_validate_patch_in_sandbox_handles_missing_binary_and_traversal(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    shutil.copy2(SAMPLE_WORKSPACE / "main.tf", workspace / "main.tf")

    runner = TerraformRunner(Settings(workspace_root=tmp_path))

    # Path traversal rejected
    traversal_res = await validate_patch_in_sandbox(
        PatchProposal(working_dir="../outside", unified_diff=VALID_DIFF),
        runner,
    )
    assert traversal_res.valid is False
    assert traversal_res.error is not None
    assert "outside" in traversal_res.error

    # Missing binary handled gracefully
    with patch.object(
        runner,
        "run",
        AsyncMock(side_effect=TerraformBinaryNotFoundError("terraform not found")),
    ):
        missing_res = await validate_patch_in_sandbox(
            PatchProposal(working_dir="ws", unified_diff=VALID_DIFF),
            runner,
        )
    assert missing_res.valid is False
    assert missing_res.error == "terraform not found"
