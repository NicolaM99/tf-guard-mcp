"""Unit tests for the safe async Terraform CLI runner."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, patch

import pytest

from tf_guard_mcp.config import Settings
from tf_guard_mcp.core.runner import (
    CommandResult,
    ForbiddenCommandError,
    PathTraversalError,
    TerraformBinaryNotFoundError,
    TerraformExecutionError,
    TerraformRunner,
    TerraformRunnerError,
    TerraformTimeoutError,
    resolve_safe_path,
)

if TYPE_CHECKING:
    from pathlib import Path


def test_resolve_safe_path_allows_nested_dir(tmp_path: Path) -> None:
    nested = tmp_path / "infra" / "prod"
    nested.mkdir(parents=True)
    assert resolve_safe_path("infra/prod", tmp_path) == nested.resolve()
    assert resolve_safe_path(str(nested), tmp_path) == nested.resolve()


def test_resolve_safe_path_rejects_traversal_and_null_bytes(tmp_path: Path) -> None:
    with pytest.raises(PathTraversalError):
        resolve_safe_path("../outside", tmp_path)

    with pytest.raises(PathTraversalError):
        resolve_safe_path("infra\x00evil", tmp_path)

    with pytest.raises(TerraformRunnerError):
        resolve_safe_path("does-not-exist", tmp_path)


def test_resolve_safe_path_rejects_file_when_expect_dir(tmp_path: Path) -> None:
    f = tmp_path / "main.tf"
    f.write_text("# test\n", encoding="utf-8")
    with pytest.raises(TerraformRunnerError):
        resolve_safe_path("main.tf", tmp_path, expect_dir=True)
    assert resolve_safe_path("main.tf", tmp_path, expect_dir=False) == f.resolve()


@pytest.mark.parametrize(
    "bad_args",
    [
        (),
        ("apply",),
        ("destroy",),
        ("import", "aws_s3_bucket.a", "b"),
        ("plan",),  # missing -lock=false
        ("plan", "-lock=false", "-destroy"),
        ("plan", "-lock=false", "-auto-approve"),
    ],
)
async def test_runner_blocks_forbidden_commands(tmp_path: Path, bad_args: tuple[str, ...]) -> None:
    runner = TerraformRunner(Settings(workspace_root=tmp_path))
    with pytest.raises(ForbiddenCommandError):
        await runner.run(bad_args, tmp_path)


async def test_runner_handles_missing_binary(tmp_path: Path) -> None:
    settings = Settings(
        workspace_root=tmp_path,
        terraform_binary="nonexistent-terraform-binary-xyz-999",
    )
    runner = TerraformRunner(settings)
    with pytest.raises(TerraformBinaryNotFoundError, match="was not found on PATH"):
        await runner.run(("version",), tmp_path)


async def test_runner_enforces_timeout(tmp_path: Path) -> None:
    runner = TerraformRunner(Settings(workspace_root=tmp_path, command_timeout_seconds=0.05))

    class _HangingReader:
        async def read(self, _n: int = -1) -> bytes:
            await asyncio.sleep(5.0)
            return b""

    class _SlowProcess:
        returncode: int | None = None
        killed = False
        stdout = _HangingReader()
        stderr = _HangingReader()

        def kill(self) -> None:
            self.killed = True

        async def wait(self) -> int:
            await asyncio.sleep(5.0)
            return -9

    slow_proc = _SlowProcess()
    with (
        patch("asyncio.create_subprocess_exec", AsyncMock(return_value=slow_proc)),
        pytest.raises(TerraformTimeoutError, match="timed out"),
    ):
        await runner.run(("version",), tmp_path)
    assert slow_proc.killed is True


async def test_runner_plan_json_success_and_error(tmp_path: Path) -> None:
    runner = TerraformRunner(Settings(workspace_root=tmp_path))

    plan_ok = CommandResult(
        args=("plan", "-lock=false"),
        returncode=2,
        stdout="changes",
        stderr="",
        duration_seconds=0.1,
    )
    show_ok = CommandResult(
        args=("show", "-json"),
        returncode=0,
        stdout='{"format_version":"1.2","resource_changes":[]}',
        stderr="",
        duration_seconds=0.05,
    )

    with patch.object(runner, "run", AsyncMock(side_effect=[plan_ok, show_ok])):
        output = await runner.plan_json(tmp_path)
        assert '"format_version":"1.2"' in output

    plan_fail = CommandResult(
        args=("plan", "-lock=false"),
        returncode=1,
        stdout="",
        stderr="Error: invalid config",
        duration_seconds=0.1,
    )
    with (
        patch.object(runner, "run", AsyncMock(return_value=plan_fail)),
        pytest.raises(TerraformExecutionError, match="terraform plan failed"),
    ):
        await runner.plan_json(tmp_path)
