"""Safe async Terraform CLI executor with path traversal guard and strict read-only policy."""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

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
        "workspace",
        "login",
        "logout",
    }
)
FORBIDDEN_FLAGS: frozenset[str] = frozenset(
    {
        "-destroy",
        "-auto-approve",
        "-lock=true",
        "-migrate-state",
        "-force-copy",
        "-reconfigure",
        "-upgrade",
        "-state-out",
        "-backup",
        "-from-module",
        "-backend-config",
    }
)

_READ_CHUNK_SIZE = 65_536
_POST_KILL_WAIT_SECONDS = 2.0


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
    truncated: bool = Field(
        default=False,
        description="True when stdout or stderr exceeded max_output_bytes and was capped.",
    )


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

    if must_exist and not expect_dir and not candidate.is_file():
        msg = f"Target path is not a file: '{candidate}'."
        raise TerraformRunnerError(msg)

    return candidate


def _resolve_cwd_sync(
    working_dir: str | Path,
    workspace_root: Path,
    *,
    allow_external_dir: bool,
) -> Path:
    """Resolve and validate the execution working directory synchronously."""
    if allow_external_dir:
        cwd = Path(working_dir).resolve()
        if not cwd.is_dir():
            msg = f"Sandbox directory does not exist: '{cwd}'."
            raise TerraformRunnerError(msg)
        return cwd
    return resolve_safe_path(working_dir, workspace_root)


async def read_bounded_file(path: Path, max_bytes: int) -> str:
    """Read a UTF-8 file off the event loop while enforcing ``max_bytes``."""

    def _read_sync() -> str:
        size = path.stat().st_size
        if size > max_bytes:
            msg = f"File '{path.name}' is {size} bytes, exceeding max_output_bytes ({max_bytes})."
            raise TerraformRunnerError(msg)
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
        if len(raw) > max_bytes:
            msg = f"File '{path.name}' exceeded max_output_bytes ({max_bytes}) while reading."
            raise TerraformRunnerError(msg)
        return raw.decode("utf-8")

    return await asyncio.to_thread(_read_sync)


def _build_sanitized_env() -> dict[str, str]:
    """Return a sanitized environment preventing CLI arg injection and interactive prompts."""
    sanitized = {
        key: value for key, value in os.environ.items() if not key.upper().startswith("TF_CLI_ARGS")
    }
    sanitized["TF_IN_AUTOMATION"] = "1"
    sanitized["TF_INPUT"] = "0"
    sanitized["CHECKPOINT_DISABLE"] = "1"
    return sanitized


def _validate_safe_basename(filename: str, *, context: str) -> None:
    """Ensure a plan filename is a plain local basename with no path separators or drives."""
    candidate = Path(filename)
    if (
        not filename
        or "\x00" in filename
        or "/" in filename
        or "\\" in filename
        or ":" in filename
        or filename in {".", ".."}
        or candidate.is_absolute()
        or bool(candidate.drive)
        or len(candidate.parts) != 1
    ):
        msg = f"Unsafe {context} '{filename}': must be a plain filename inside working_dir."
        raise ForbiddenCommandError(msg)


def _normalize_flag(token: str) -> str:
    """Normalize Terraform single/double-dash flags (Go flag accepts both '-' and '--')."""
    stripped = token.strip().lower()
    if stripped.startswith("--"):
        return stripped[1:]
    return stripped


def _validate_command_args(args: Sequence[str]) -> tuple[str, ...]:
    """Validate that Terraform arguments strictly adhere to the read-only policy."""
    if not args:
        msg = "Terraform command arguments cannot be empty."
        raise ForbiddenCommandError(msg)

    for token in args:
        if "\x00" in token:
            msg = "Null byte detected in Terraform command arguments."
            raise ForbiddenCommandError(msg)

    subcommand = args[0].strip().lower()
    if subcommand in FORBIDDEN_SUBCOMMANDS or subcommand not in ALLOWED_SUBCOMMANDS:
        msg = (
            f"Terraform subcommand '{args[0]}' is forbidden. "
            f"Allowed read-only subcommands: {sorted(ALLOWED_SUBCOMMANDS)}."
        )
        raise ForbiddenCommandError(msg)

    tail = tuple(args[1:])
    normalized_tail: list[str] = []
    for token in tail:
        normalized = _normalize_flag(token)
        normalized_tail.append(normalized)
        if normalized in FORBIDDEN_FLAGS or any(
            normalized.startswith(f"{flag}=") for flag in FORBIDDEN_FLAGS
        ):
            msg = f"Mutating flag '{token}' is strictly forbidden."
            raise ForbiddenCommandError(msg)
        if normalized == "-lock" or (
            normalized.startswith("-lock=") and normalized != "-lock=false"
        ):
            msg = f"Flag '{token}' is forbidden: state locking must remain disabled (-lock=false)."
            raise ForbiddenCommandError(msg)
        if normalized == "-input" or (
            normalized.startswith("-input=") and normalized != "-input=false"
        ):
            msg = f"Flag '{token}' is forbidden: interactive prompts must remain disabled."
            raise ForbiddenCommandError(msg)
        if normalized == "-backend" or (
            normalized.startswith("-backend=") and normalized != "-backend=false"
        ):
            msg = f"Flag '{token}' is forbidden: remote backend initialization is disabled."
            raise ForbiddenCommandError(msg)
        if normalized == "-out":
            msg = "Pass '-out=<filename>' as a single argument rather than separate '-out'."
            raise ForbiddenCommandError(msg)
        if normalized.startswith("-out="):
            _validate_safe_basename(token.split("=", 1)[1], context="-out target")

    if subcommand == "init":
        if "-backend=false" not in normalized_tail:
            msg = "Terraform 'init' invocations must explicitly pass '-backend=false'."
            raise ForbiddenCommandError(msg)
        if "-input=false" not in normalized_tail:
            msg = "Terraform 'init' invocations must explicitly pass '-input=false'."
            raise ForbiddenCommandError(msg)

    if subcommand == "plan":
        if "-lock=false" not in normalized_tail:
            msg = "Terraform 'plan' invocations must explicitly pass '-lock=false'."
            raise ForbiddenCommandError(msg)
        if "-input=false" not in normalized_tail:
            msg = "Terraform 'plan' invocations must explicitly pass '-input=false'."
            raise ForbiddenCommandError(msg)

    return tuple(args)


async def _read_stream_bounded(
    stream: asyncio.StreamReader | None,
    max_bytes: int,
) -> tuple[bytes, bool]:
    """Read up to ``max_bytes`` from an async subprocess stream and discard excess without OOM."""
    if stream is None:
        return b"", False

    chunks: list[bytes] = []
    collected = 0
    truncated = False

    while True:
        chunk = await stream.read(_READ_CHUNK_SIZE)
        if not chunk:
            break
        if collected < max_bytes:
            remaining = max_bytes - collected
            if len(chunk) <= remaining:
                chunks.append(chunk)
                collected += len(chunk)
            else:
                chunks.append(chunk[:remaining])
                collected = max_bytes
                truncated = True
        else:
            truncated = True

    return b"".join(chunks), truncated


async def _terminate_process_tree(process: asyncio.subprocess.Process) -> None:
    """Forcefully terminate a subprocess and any child provider processes."""
    pid: int | None = getattr(process, "pid", None)
    if pid is not None:
        if sys.platform == "win32":
            taskkill = shutil.which("taskkill")
            if taskkill:
                with contextlib.suppress(OSError, TimeoutError):
                    killer = await asyncio.create_subprocess_exec(
                        taskkill,
                        "/F",
                        "/T",
                        "/PID",
                        str(pid),
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                    )
                    async with asyncio.timeout(_POST_KILL_WAIT_SECONDS):
                        await killer.wait()
        else:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pid, signal.SIGKILL)

    with contextlib.suppress(ProcessLookupError, OSError):
        process.kill()

    with contextlib.suppress(ProcessLookupError, TimeoutError, OSError):
        async with asyncio.timeout(_POST_KILL_WAIT_SECONDS):
            await process.wait()


def _subprocess_group_kwargs() -> dict[str, Any]:
    """Return platform-appropriate kwargs to isolate subprocesses into their own process group."""
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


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
        """Execute an allowlisted read-only Terraform command asynchronously."""
        validated_args = _validate_command_args(args)
        cwd = await asyncio.to_thread(
            _resolve_cwd_sync,
            working_dir,
            self._settings.workspace_root,
            allow_external_dir=allow_external_dir,
        )

        effective_timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else self._settings.command_timeout_seconds
        )
        env = _build_sanitized_env()
        max_bytes = self._settings.max_output_bytes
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
                **_subprocess_group_kwargs(),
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
                (raw_stdout, out_trunc), (raw_stderr, err_trunc), _ = await asyncio.gather(
                    _read_stream_bounded(process.stdout, max_bytes),
                    _read_stream_bounded(process.stderr, max_bytes),
                    process.wait(),
                )
        except TimeoutError as exc:
            await _terminate_process_tree(process)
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
        except asyncio.CancelledError:
            await _terminate_process_tree(process)
            raise

        duration = time.monotonic() - started
        stdout_text = raw_stdout.decode("utf-8", errors="replace")
        stderr_text = raw_stderr.decode("utf-8", errors="replace")
        returncode = process.returncode if process.returncode is not None else -1
        truncated = out_trunc or err_trunc

        logger.info(
            "terraform_exec_complete",
            subcommand=validated_args[0],
            returncode=returncode,
            duration_seconds=round(duration, 4),
            truncated=truncated,
        )

        return CommandResult(
            args=validated_args,
            returncode=returncode,
            stdout=stdout_text,
            stderr=stderr_text,
            duration_seconds=duration,
            truncated=truncated,
        )

    async def plan_json(
        self,
        working_dir: str | Path,
        *,
        plan_file: str | None = None,
        allow_external_dir: bool = False,
    ) -> str:
        """Generate a read-only plan without state locking and return ``terraform show -json``."""
        cwd = await asyncio.to_thread(
            _resolve_cwd_sync,
            working_dir,
            self._settings.workspace_root,
            allow_external_dir=allow_external_dir,
        )
        safe_name = plan_file or f".tfguard-{uuid.uuid4().hex}.plan"
        _validate_safe_basename(safe_name, context="plan_file")
        out_path = cwd / safe_name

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
            if show_res.truncated:
                msg = (
                    "terraform show -json output exceeded max_output_bytes "
                    f"({self._settings.max_output_bytes}) and was truncated."
                )
                raise TerraformRunnerError(msg)
            return show_res.stdout
        finally:
            with contextlib.suppress(OSError):
                await asyncio.to_thread(out_path.unlink, missing_ok=True)
