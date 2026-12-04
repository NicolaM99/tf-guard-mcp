"""Safe async Terraform CLI executor with path traversal guard and strict read-only policy."""

from __future__ import annotations

import asyncio
import contextlib
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import BaseModel, ConfigDict, Field

from tf_guard_mcp.config import Settings, get_logger

if TYPE_CHECKING:
    from collections.abc import Sequence

logger = get_logger(__name__)

ALLOWED_SUBCOMMANDS: frozenset[str] = frozenset({"init", "validate", "plan", "show", "version"})
FORBIDDEN_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "apply",
        "destroy",
        "import",
        "taint",
        "untaint",
        "force-unlock",
        "state",
        "push",
        "refresh",
        "console",
    }
)


class TerraformRunnerError(Exception):
    """Base exception for deterministic Terraform CLI execution errors."""


class PathTraversalError(TerraformRunnerError):
    """Raised when a target directory escapes the configured workspace root."""


class ForbiddenCommandError(TerraformRunnerError):
    """Raised when an invocation attempts a mutating or non-allowlisted Terraform subcommand."""


class TerraformBinaryNotFoundError(TerraformRunnerError):
    """Raised when the configured Terraform binary is not installed or not on PATH."""


class TerraformTimeoutError(TerraformRunnerError):
    """Raised when a Terraform subprocess exceeds the configured timeout."""


class TerraformExecutionError(TerraformRunnerError):
    """Raised when Terraform exits with an unexpected non-zero return code."""

    def __init__(self, message: str, *, returncode: int, stderr: str) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr


class CommandResult(BaseModel):
    """Immutable result captured from a Terraform CLI invocation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    args: tuple[str, ...] = Field(..., min_length=1)
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float = Field(ge=0.0)


def resolve_safe_path(
    target: str | Path,
    workspace_root: Path,
    *,
    must_exist: bool = True,
    expect_dir: bool = True,
) -> Path:
    """Resolve ``target`` and enforce containment within ``workspace_root``.

    Relative paths are interpreted relative to ``workspace_root``. Any attempt to
    escape via ``..`` segments or symlinks raises ``PathTraversalError``.
    """
    if "\x00" in str(target):
        msg = "Null byte detected in path parameter."
        raise PathTraversalError(msg)

    root = workspace_root.expanduser().resolve()
    raw_path = Path(target)
    candidate = (root / raw_path).resolve() if not raw_path.is_absolute() else raw_path.resolve()

    if not candidate.is_relative_to(root):
        msg = f"Path '{target}' resolves outside the allowed workspace root '{root}'."
        raise PathTraversalError(msg)

    if must_exist and not candidate.exists():
        msg = f"Target path does not exist: '{candidate}'."
        raise TerraformRunnerError(msg)

    if must_exist and expect_dir and not candidate.is_dir():
        msg = f"Target path is not a directory: '{candidate}'."
        raise TerraformRunnerError(msg)

    return candidate


def _build_sanitized_env() -> dict[str, str]:
    """Return a sanitized environment preventing CLI arg injection and interactive prompts."""
    sanitized = {
        key: value for key, value in os.environ.items() if not key.upper().startswith("TF_CLI_ARGS")
    }
    sanitized["TF_IN_AUTOMATION"] = "1"
    sanitized["TF_INPUT"] = "0"
    sanitized["CHECKPOINT_DISABLE"] = "1"
    return sanitized


def _validate_command_args(args: Sequence[str]) -> tuple[str, ...]:
    """Validate that Terraform arguments strictly adhere to the read-only policy."""
    if not args:
        msg = "Terraform command arguments cannot be empty."
        raise ForbiddenCommandError(msg)

    subcommand = args[0].strip().lower()
    if subcommand in FORBIDDEN_SUBCOMMANDS or subcommand not in ALLOWED_SUBCOMMANDS:
        msg = (
            f"Terraform subcommand '{args[0]}' is forbidden. "
            f"Allowed read-only subcommands: {sorted(ALLOWED_SUBCOMMANDS)}."
        )
        raise ForbiddenCommandError(msg)

    for token in args[1:]:
        lowered = token.strip().lower()
        if lowered in {"-destroy", "-auto-approve", "-lock=true"}:
            msg = f"Mutating flag '{token}' is strictly forbidden."
            raise ForbiddenCommandError(msg)

    if subcommand == "plan":
        if not any(a == "-lock=false" for a in args[1:]):
            msg = "Terraform 'plan' invocations must explicitly pass '-lock=false'."
            raise ForbiddenCommandError(msg)
        if not any(a == "-input=false" for a in args[1:]):
            msg = "Terraform 'plan' invocations must explicitly pass '-input=false'."
            raise ForbiddenCommandError(msg)

    return tuple(args)


class TerraformRunner:
    """Async subprocess wrapper around the Terraform CLI with strict safety guardrails."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or Settings()

    @property
    def settings(self) -> Settings:
        """Return the immutable Settings bound to this runner."""
        return self._settings

    async def run(
        self,
        args: Sequence[str],
        working_dir: str | Path,
        *,
        timeout_seconds: float | None = None,
        allow_external_dir: bool = False,
    ) -> CommandResult:
        """Execute an allowlisted read-only Terraform command asynchronously.

        Args:
            args: Terraform CLI subcommand and flags (excluding the binary name).
            working_dir: Target directory; validated against ``settings.workspace_root``
                unless ``allow_external_dir=True`` (reserved for isolated temp sandboxes).
            timeout_seconds: Optional per-call timeout override.
            allow_external_dir: Permit execution in an isolated temporary directory.

        Returns:
            Immutable ``CommandResult`` containing stdout, stderr, returncode, and duration.
        """
        validated_args = _validate_command_args(args)
        if allow_external_dir:
            cwd = Path(working_dir).resolve()
            if not cwd.is_dir():
                msg = f"Sandbox directory does not exist: '{cwd}'."
                raise TerraformRunnerError(msg)
        else:
            cwd = resolve_safe_path(working_dir, self._settings.workspace_root)

        effective_timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else self._settings.command_timeout_seconds
        )
        env = _build_sanitized_env()
        started = time.monotonic()

        logger.info(
            "terraform_exec_start",
            binary=self._settings.terraform_binary,
            subcommand=validated_args[0],
            cwd=str(cwd),
            timeout_seconds=effective_timeout,
        )

        try:
            process = await asyncio.create_subprocess_exec(
                self._settings.terraform_binary,
                *validated_args,
                cwd=str(cwd),
                env=env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            msg = (
                f"Terraform binary '{self._settings.terraform_binary}' was not found on PATH. "
                "Install Terraform or set TF_GUARD_TERRAFORM_BINARY to the executable path."
            )
            logger.error("terraform_binary_missing", binary=self._settings.terraform_binary)
            raise TerraformBinaryNotFoundError(msg) from exc

        try:
            async with asyncio.timeout(effective_timeout):
                raw_stdout, raw_stderr = await process.communicate()
        except TimeoutError as exc:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            with contextlib.suppress(ProcessLookupError):
                await process.wait()
            msg = (
                f"Terraform '{validated_args[0]}' timed out after {effective_timeout:.1f}s "
                f"in '{cwd}'."
            )
            logger.error(
                "terraform_exec_timeout",
                subcommand=validated_args[0],
                timeout_seconds=effective_timeout,
            )
            raise TerraformTimeoutError(msg) from exc

        duration = time.monotonic() - started
        max_bytes = self._settings.max_output_bytes
        stdout_text = raw_stdout[:max_bytes].decode("utf-8", errors="replace")
        stderr_text = raw_stderr[:max_bytes].decode("utf-8", errors="replace")
        returncode = process.returncode if process.returncode is not None else -1

        logger.info(
            "terraform_exec_complete",
            subcommand=validated_args[0],
            returncode=returncode,
            duration_seconds=round(duration, 4),
        )

        return CommandResult(
            args=validated_args,
            returncode=returncode,
            stdout=stdout_text,
            stderr=stderr_text,
            duration_seconds=duration,
        )

    async def plan_json(
        self,
        working_dir: str | Path,
        *,
        plan_file: str = "tfguard.plan",
        allow_external_dir: bool = False,
    ) -> str:
        """Generate a read-only plan without state locking and return ``terraform show -json``."""
        cwd = (
            Path(working_dir).resolve()
            if allow_external_dir
            else resolve_safe_path(working_dir, self._settings.workspace_root)
        )
        out_path = cwd / plan_file
        try:
            plan_res = await self.run(
                (
                    "plan",
                    "-detailed-exitcode",
                    "-lock=false",
                    "-input=false",
                    "-no-color",
                    f"-out={out_path.name}",
                ),
                cwd,
                allow_external_dir=allow_external_dir,
            )
            # Exit code 0 = no changes, 2 = changes present, 1 = error
            if plan_res.returncode not in (0, 2):
                msg = f"terraform plan failed with exit code {plan_res.returncode}."
                raise TerraformExecutionError(
                    msg, returncode=plan_res.returncode, stderr=plan_res.stderr
                )

            show_res = await self.run(
                ("show", "-json", "-no-color", out_path.name),
                cwd,
                allow_external_dir=allow_external_dir,
            )
            if show_res.returncode != 0:
                msg = f"terraform show -json failed with exit code {show_res.returncode}."
                raise TerraformExecutionError(
                    msg, returncode=show_res.returncode, stderr=show_res.stderr
                )
            return show_res.stdout
        finally:
            with contextlib.suppress(OSError):
                if out_path.exists():
                    out_path.unlink()
