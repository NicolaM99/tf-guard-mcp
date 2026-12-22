"""Isolated temporary-directory sandbox for applying and validating Terraform patches."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tf_guard_mcp.config import get_logger
from tf_guard_mcp.core.parser import PlanParseError, parse_drift_report
from tf_guard_mcp.core.runner import (
    PathTraversalError,
    TerraformRunner,
    TerraformRunnerError,
    resolve_safe_path,
)
from tf_guard_mcp.models.patch import (
    DiagnosticSeverity,
    PatchProposal,
    TerraformDiagnostic,
    ValidationResult,
)

logger = get_logger(__name__)

ALLOWED_PATCH_SUFFIXES: tuple[str, ...] = (".tf", ".tf.json")
COPYABLE_SUFFIXES: tuple[str, ...] = (".tf", ".tf.json", ".tfvars", ".tfvars.json", ".hcl")

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class PatchApplicationError(Exception):
    """Raised when a unified diff is malformed, targets forbidden files, or fails to apply."""


@dataclass(frozen=True, slots=True)
class _DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _FilePatch:
    old_path: str
    new_path: str
    hunks: tuple[_DiffHunk, ...]


class _RawDiagPos(BaseModel):
    model_config = ConfigDict(extra="ignore")

    line: int | None = None


class _RawDiagRange(BaseModel):
    model_config = ConfigDict(extra="ignore")

    filename: str | None = None
    start: _RawDiagPos | None = None
    end: _RawDiagPos | None = None


class _RawDiagnostic(BaseModel):
    model_config = ConfigDict(extra="ignore")

    severity: str = "error"
    summary: str = "Terraform validation diagnostic"
    detail: str = ""
    range: _RawDiagRange | None = None


class _RawValidateOutput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    valid: bool = False
    diagnostics: list[_RawDiagnostic] = Field(default_factory=list)


def _strip_diff_prefix(raw_path: str) -> str:
    """Normalize git-style ``a/`` or ``b/`` diff path prefixes and quoted filenames."""
    cleaned = raw_path.strip().split("\t", 1)[0].strip().strip('"')
    if cleaned in ("/dev/null", "dev/null"):
        return "/dev/null"
    if cleaned.startswith(("a/", "b/")):
        return cleaned[2:]
    return cleaned


def _validate_patch_target(rel_path: str) -> Path:
    """Ensure a unified diff target stays inside the sandbox and only modifies .tf files."""
    if "\x00" in rel_path or ":" in rel_path or rel_path.startswith(("/", "\\")):
        msg = f"Patch target '{rel_path}' must be a relative path inside the working directory."
        raise PatchApplicationError(msg)

    candidate = Path(rel_path)
    if (
        candidate.is_absolute()
        or bool(candidate.drive)
        or ".." in candidate.parts
        or ".terraform" in candidate.parts
        or ".git" in candidate.parts
    ):
        msg = f"Path traversal or forbidden directory detected in patch target '{rel_path}'."
        raise PatchApplicationError(msg)

    lowered = rel_path.lower()
    if not lowered.endswith(ALLOWED_PATCH_SUFFIXES):
        msg = (
            f"Patch target '{rel_path}' is not permitted. "
            f"Only {ALLOWED_PATCH_SUFFIXES} files may be patched."
        )
        raise PatchApplicationError(msg)

    return candidate


def parse_unified_diff(unified_diff: str) -> tuple[_FilePatch, ...]:
    """Deterministically parse a standard unified diff into file patches and validated hunks."""
    lines = unified_diff.splitlines()
    patches: list[_FilePatch] = []
    idx = 0
    total = len(lines)

    while idx < total:
        line = lines[idx]
        if not line.startswith("--- "):
            idx += 1
            continue

        if idx + 1 >= total or not lines[idx + 1].startswith("+++ "):
            msg = f"Malformed unified diff: missing '+++' header after line {idx + 1}."
            raise PatchApplicationError(msg)

        old_path = _strip_diff_prefix(line[4:])
        new_path = _strip_diff_prefix(lines[idx + 1][4:])
        idx += 2

        hunks: list[_DiffHunk] = []
        while idx < total and not lines[idx].startswith("--- "):
            if not lines[idx].startswith("@@ "):
                idx += 1
                continue

            header_line_no = idx + 1
            match = _HUNK_HEADER_RE.match(lines[idx])
            if match is None:
                msg = f"Invalid unified diff hunk header at line {header_line_no}: '{lines[idx]}'."
                raise PatchApplicationError(msg)

            old_start = int(match.group(1))
            old_count = int(match.group(2)) if match.group(2) is not None else 1
            new_start = int(match.group(3))
            new_count = int(match.group(4)) if match.group(4) is not None else 1
            idx += 1

            hunk_lines: list[str] = []
            seen_old = 0
            seen_new = 0

            while idx < total:
                cur = lines[idx]
                if cur.startswith(("@@ ", "--- ", "diff --git ")):
                    break
                if cur.startswith("\\ No newline at end of file"):
                    idx += 1
                    continue
                if cur.startswith(" "):
                    hunk_lines.append(cur)
                    seen_old += 1
                    seen_new += 1
                elif cur.startswith("-"):
                    hunk_lines.append(cur)
                    seen_old += 1
                elif cur.startswith("+"):
                    hunk_lines.append(cur)
                    seen_new += 1
                elif cur == "" and (seen_old < old_count or seen_new < new_count):
                    # Tolerate editors that strip trailing space on blank context lines
                    hunk_lines.append(" ")
                    seen_old += 1
                    seen_new += 1
                elif cur == "":
                    idx += 1
                    break
                else:
                    msg = f"Unexpected line inside hunk at line {idx + 1}: '{cur}'."
                    raise PatchApplicationError(msg)
                idx += 1

            if seen_old != old_count or seen_new != new_count:
                msg = (
                    f"Hunk line count mismatch at line {header_line_no} for '{new_path}': "
                    f"header declared -{old_count}/+{new_count}, got -{seen_old}/+{seen_new}."
                )
                raise PatchApplicationError(msg)

            hunks.append(
                _DiffHunk(
                    old_start=old_start,
                    old_count=old_count,
                    new_start=new_start,
                    new_count=new_count,
                    lines=tuple(hunk_lines),
                )
            )

        if not hunks:
            msg = f"Unified diff for '{new_path}' contains no hunks."
            raise PatchApplicationError(msg)

        patches.append(_FilePatch(old_path=old_path, new_path=new_path, hunks=tuple(hunks)))

    if not patches:
        msg = "No valid unified diff file headers ('--- ' / '+++ ') found in patch."
        raise PatchApplicationError(msg)

    return tuple(patches)


def apply_unified_diff(sandbox_dir: Path, unified_diff: str) -> tuple[str, ...]:
    """Apply a unified diff strictly to non-symlink ``.tf`` files inside ``sandbox_dir``."""
    file_patches = parse_unified_diff(unified_diff)
    applied_files: list[str] = []
    sandbox_root = sandbox_dir.resolve()

    for patch in file_patches:
        if patch.new_path == "/dev/null":
            msg = "Deleting files via patch is not supported in sandbox validation."
            raise PatchApplicationError(msg)

        rel_target = _validate_patch_target(patch.new_path)
        raw_target = sandbox_root / rel_target
        if raw_target.is_symlink() or any(
            (sandbox_root / parent).is_symlink()
            for parent in rel_target.parents
            if parent != Path()
        ):
            msg = f"Refusing to patch symlink target '{rel_target}'."
            raise PatchApplicationError(msg)

        target_path = raw_target.resolve()
        if not target_path.is_relative_to(sandbox_root):
            msg = f"Resolved patch target '{rel_target}' escapes sandbox directory."
            raise PatchApplicationError(msg)

        if patch.old_path == "/dev/null":
            original_lines: list[str] = []
        else:
            if not target_path.exists():
                msg = f"Target file '{rel_target}' does not exist in working directory."
                raise PatchApplicationError(msg)
            original_lines = target_path.read_text(encoding="utf-8").splitlines()

        result_lines: list[str] = []
        cursor = 0

        for hunk in patch.hunks:
            target_idx = max(hunk.old_start - 1, 0)
            if target_idx < cursor or target_idx > len(original_lines):
                msg = (
                    f"Hunk start line {hunk.old_start} is out of bounds for '{rel_target}' "
                    f"(file has {len(original_lines)} lines)."
                )
                raise PatchApplicationError(msg)

            result_lines.extend(original_lines[cursor:target_idx])
            cursor = target_idx

            for hline in hunk.lines:
                prefix = hline[0]
                content = hline[1:]
                if prefix == " ":
                    if cursor >= len(original_lines) or original_lines[cursor] != content:
                        msg = (
                            f"Context mismatch applying patch to '{rel_target}' at line "
                            f"{cursor + 1}: expected '{content}'."
                        )
                        raise PatchApplicationError(msg)
                    result_lines.append(original_lines[cursor])
                    cursor += 1
                elif prefix == "-":
                    if cursor >= len(original_lines) or original_lines[cursor] != content:
                        msg = (
                            f"Removal mismatch applying patch to '{rel_target}' at line "
                            f"{cursor + 1}: expected '{content}'."
                        )
                        raise PatchApplicationError(msg)
                    cursor += 1
                elif prefix == "+":
                    result_lines.append(content)

        result_lines.extend(original_lines[cursor:])
        target_path.parent.mkdir(parents=True, exist_ok=True)
        final_text = "\n".join(result_lines) + ("\n" if result_lines else "")
        target_path.write_text(final_text, encoding="utf-8")
        posix_path = rel_target.as_posix()
        if posix_path not in applied_files:
            applied_files.append(posix_path)

    return tuple(applied_files)


def _copy_terraform_sources(source_dir: Path, dest_dir: Path) -> None:
    """Copy real Terraform source files into the sandbox, skipping symlinks and .terraform."""
    resolved_source = source_dir.resolve()
    for current_root, dirnames, filenames in os.walk(resolved_source, followlinks=False):
        root_path = Path(current_root)
        dirnames[:] = [
            d
            for d in dirnames
            if d not in {".terraform", ".git"} and not (root_path / d).is_symlink()
        ]
        for filename in filenames:
            if not filename.lower().endswith(COPYABLE_SUFFIXES):
                continue
            item = root_path / filename
            if item.is_symlink() or not item.is_file():
                continue
            rel = item.relative_to(resolved_source)
            target = dest_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target, follow_symlinks=False)


def _prepare_sandbox_sync(
    source_dir: Path,
    sandbox_dir: Path,
    unified_diff: str,
    state_src: Path | None,
    *,
    max_state_bytes: int,
) -> tuple[str, ...]:
    """Perform synchronous file copy and unified diff application off the event loop."""
    _copy_terraform_sources(source_dir, sandbox_dir)
    applied_files = apply_unified_diff(sandbox_dir, unified_diff)
    if state_src is not None:
        state_size = state_src.stat().st_size
        if state_size > max_state_bytes:
            msg = (
                f"State fixture '{state_src.name}' is {state_size} bytes, "
                f"exceeding max_output_bytes ({max_state_bytes})."
            )
            raise PatchApplicationError(msg)
        shutil.copy2(state_src, sandbox_dir / "terraform.tfstate", follow_symlinks=False)
    return applied_files


def _parse_validate_diagnostics(raw_stdout: str) -> tuple[bool, tuple[TerraformDiagnostic, ...]]:
    """Parse ``terraform validate -json`` output into structured diagnostics."""
    try:
        parsed = _RawValidateOutput.model_validate(json.loads(raw_stdout))
    except (json.JSONDecodeError, ValidationError):
        return False, (
            TerraformDiagnostic(
                severity=DiagnosticSeverity.ERROR,
                summary="Unable to parse terraform validate JSON output.",
                detail=raw_stdout[:500],
            ),
        )

    diagnostics: list[TerraformDiagnostic] = []
    for diag in parsed.diagnostics:
        sev = (
            DiagnosticSeverity.WARNING
            if diag.severity.lower() == "warning"
            else DiagnosticSeverity.ERROR
        )
        filename = diag.range.filename if diag.range else None
        line_start = diag.range.start.line if diag.range and diag.range.start else None
        line_end = diag.range.end.line if diag.range and diag.range.end else None
        diagnostics.append(
            TerraformDiagnostic(
                severity=sev,
                summary=diag.summary,
                detail=diag.detail,
                filename=filename,
                line_start=line_start,
                line_end=line_end,
            )
        )

    return parsed.valid, tuple(diagnostics)


async def validate_patch_in_sandbox(
    proposal: PatchProposal,
    runner: TerraformRunner,
) -> ValidationResult:
    """Apply a proposed unified diff in an isolated temp dir and validate with Terraform."""
    try:
        source_dir = resolve_safe_path(proposal.working_dir, runner.settings.workspace_root)
    except (PathTraversalError, TerraformRunnerError) as exc:
        return ValidationResult(valid=False, error=str(exc))

    state_src: Path | None = None
    if proposal.state_fixture_path is not None:
        try:
            state_src = resolve_safe_path(
                proposal.state_fixture_path,
                runner.settings.workspace_root,
                must_exist=True,
                expect_dir=False,
            )
        except (PathTraversalError, TerraformRunnerError) as exc:
            return ValidationResult(valid=False, error=str(exc))

    with tempfile.TemporaryDirectory(prefix="tf-guard-sandbox-") as tmp_dir:
        sandbox_dir = Path(tmp_dir)

        try:
            applied_files = await asyncio.to_thread(
                _prepare_sandbox_sync,
                source_dir,
                sandbox_dir,
                proposal.unified_diff,
                state_src,
                max_state_bytes=runner.settings.max_output_bytes,
            )
        except (PatchApplicationError, OSError) as exc:
            return ValidationResult(
                valid=False,
                diagnostics=(
                    TerraformDiagnostic(
                        severity=DiagnosticSeverity.ERROR,
                        summary="Patch application failed",
                        detail=str(exc),
                    ),
                ),
                error=str(exc),
            )

        try:
            init_res = await runner.run(
                ("init", "-backend=false", "-input=false", "-no-color"),
                sandbox_dir,
                allow_external_dir=True,
            )
        except TerraformRunnerError as exc:
            return ValidationResult(
                valid=False,
                applied_files=applied_files,
                error=str(exc),
            )

        if init_res.returncode != 0:
            return ValidationResult(
                valid=False,
                init_succeeded=False,
                applied_files=applied_files,
                diagnostics=(
                    TerraformDiagnostic(
                        severity=DiagnosticSeverity.ERROR,
                        summary="terraform init -backend=false failed",
                        detail=init_res.stderr.strip() or init_res.stdout.strip(),
                    ),
                ),
                error=f"terraform init failed with exit code {init_res.returncode}.",
            )

        try:
            validate_res = await runner.run(
                ("validate", "-json", "-no-color"),
                sandbox_dir,
                allow_external_dir=True,
            )
        except TerraformRunnerError as exc:
            return ValidationResult(
                valid=False,
                init_succeeded=True,
                applied_files=applied_files,
                error=str(exc),
            )

        validate_ok, diagnostics = _parse_validate_diagnostics(validate_res.stdout)
        validate_succeeded = validate_res.returncode == 0 and validate_ok

        if not validate_succeeded:
            return ValidationResult(
                valid=False,
                init_succeeded=True,
                validate_succeeded=False,
                applied_files=applied_files,
                diagnostics=diagnostics,
                error="terraform validate reported configuration errors.",
            )

        if not proposal.run_plan:
            return ValidationResult(
                valid=True,
                init_succeeded=True,
                validate_succeeded=True,
                plan_succeeded=None,
                applied_files=applied_files,
                diagnostics=diagnostics,
            )

        try:
            plan_json_output = await runner.plan_json(sandbox_dir, allow_external_dir=True)
            drift_report = parse_drift_report(
                plan_json_output,
                working_dir=str(source_dir),
            )
        except (TerraformRunnerError, PlanParseError) as exc:
            logger.warning("sandbox_plan_failed", error=str(exc))
            return ValidationResult(
                valid=False,
                init_succeeded=True,
                validate_succeeded=True,
                plan_succeeded=False,
                applied_files=applied_files,
                diagnostics=diagnostics,
                error=str(exc),
            )

        return ValidationResult(
            valid=True,
            init_succeeded=True,
            validate_succeeded=True,
            plan_succeeded=True,
            applied_files=applied_files,
            diagnostics=diagnostics,
            drift_report=drift_report,
        )
