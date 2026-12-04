"""Adversarial stress tests covering security boundaries, resource limits, and edge cases."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING

import pytest

from tf_guard_mcp.config import Settings
from tf_guard_mcp.core.auditor import audit_planned_resources
from tf_guard_mcp.core.parser import (
    KNOWN_AFTER_APPLY,
    PlannedResourceSnapshot,
    extract_planned_resources,
    parse_drift_report,
    redact_sensitive,
)
from tf_guard_mcp.core.runner import (
    ForbiddenCommandError,
    TerraformRunner,
    _read_stream_bounded,
)
from tf_guard_mcp.core.sandbox import (
    PatchApplicationError,
    _copy_terraform_sources,
    apply_unified_diff,
)
from tf_guard_mcp.models.drift import REDACTED_SENSITIVE, Severity
from tf_guard_mcp.server import build_effective_settings
from tf_guard_mcp.tools.audit_security import audit_security
from tf_guard_mcp.tools.scan_drift import scan_drift

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize(
    "forbidden_args",
    [
        ("init",),  # missing -backend=false and -input=false
        ("init", "-backend=false"),  # missing -input=false
        ("init", "-backend=false", "-input=false", "-migrate-state"),
        ("init", "-backend=false", "-input=false", "-reconfigure"),
        ("init", "-backend=false", "-input=false", "-upgrade"),
        ("plan", "-lock=false"),  # missing -input=false
        ("plan", "-lock=false", "-input=false", "-out"),
        ("plan", "-lock=false", "-input=false", "-out=../escape.plan"),
        ("plan", "-lock=false", "-input=false", "-out=C:/escape.plan"),
        ("plan", "-lock=false", "-input=false", "-out=sub/escape.plan"),
        ("workspace", "delete", "prod"),
    ],
)
async def test_runner_blocks_all_adversarial_cli_flags(
    tmp_path: Path,
    forbidden_args: tuple[str, ...],
) -> None:
    runner = TerraformRunner(Settings(workspace_root=tmp_path))
    with pytest.raises(ForbiddenCommandError):
        await runner.run(forbidden_args, tmp_path)


async def test_bounded_stream_reader_caps_memory_and_flags_truncation() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"A" * 2048)
    reader.feed_data(b"B" * 2048)
    reader.feed_eof()

    data, truncated = await _read_stream_bounded(reader, max_bytes=1500)
    assert len(data) == 1500
    assert data == b"A" * 1500
    assert truncated is True


@pytest.mark.parametrize(
    "adversarial_diff",
    [
        # Windows drive prefix bypass attempt
        "--- a/C:/evil.tf\n+++ b/C:/evil.tf\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        "--- a/C:evil.tf\n+++ b/C:evil.tf\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        # Truncated hunk (declares -2/+2, only provides 1 line)
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,2 +1,2 @@\n-only_one_line\n+only_one_line\n",
    ],
)
def test_sandbox_rejects_drive_prefixes_and_truncated_hunks(
    tmp_path: Path,
    adversarial_diff: str,
) -> None:
    (tmp_path / "main.tf").write_text("only_one_line\nsecond_line\n", encoding="utf-8")
    with pytest.raises(PatchApplicationError):
        apply_unified_diff(tmp_path, adversarial_diff)


def test_sandbox_skips_symlinks_on_copy_and_patch(tmp_path: Path) -> None:
    outside_secret = tmp_path / "outside_secret.tf"
    outside_secret.write_text("# secret outside workspace\n", encoding="utf-8")

    source_dir = tmp_path / "src_ws"
    source_dir.mkdir()
    (source_dir / "legit.tf").write_text("# legit\n", encoding="utf-8")

    symlink_file = source_dir / "linked.tf"
    try:
        symlink_file.symlink_to(outside_secret)
    except OSError:
        pytest.skip("OS prevents unprivileged symlink creation on this host")

    dest_dir = tmp_path / "sandbox"
    dest_dir.mkdir()
    _copy_terraform_sources(source_dir, dest_dir)

    assert (dest_dir / "legit.tf").exists()
    assert not (dest_dir / "linked.tf").exists()

    # Direct symlink inside sandbox must also be rejected by apply_unified_diff
    sandbox_link = dest_dir / "evil_link.tf"
    sandbox_link.symlink_to(outside_secret)
    diff = (
        "--- a/evil_link.tf\n"
        "+++ b/evil_link.tf\n"
        "@@ -1,1 +1,1 @@\n"
        "-# secret outside workspace\n"
        "+# pwned\n"
    )
    with pytest.raises(PatchApplicationError, match="symlink"):
        apply_unified_diff(dest_dir, diff)


def test_parser_handles_after_unknown_and_numeric_token_keys() -> None:
    plan_doc = {
        "format_version": "1.2",
        "terraform_version": "1.10.0",
        "resource_changes": [
            {
                "address": "aws_iam_access_key.rotator",
                "type": "aws_iam_access_key",
                "name": "rotator",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {"token_ttl": 3600, "user": "deploy"},
                    "after_unknown": {"arn": True, "secret": True},
                    "before_sensitive": False,
                    "after_sensitive": {"secret": True},
                },
            }
        ],
    }
    report = parse_drift_report(json.dumps(plan_doc), working_dir="/ws")
    drift = report.resources[0]
    by_path = {d.path: d for d in drift.attribute_diffs}

    assert by_path["arn"].after == KNOWN_AFTER_APPLY
    assert by_path["arn"].sensitive is False
    assert by_path["secret"].after == REDACTED_SENSITIVE
    assert by_path["secret"].sensitive is True
    # Numeric configuration field containing 'token' must NOT be falsely redacted
    assert by_path["token_ttl"].after == 3600
    assert by_path["token_ttl"].sensitive is False

    cleaned, was_redacted = redact_sensitive({"secret_version": 2, "api_secret": "xyz"}, None)
    assert was_redacted is True
    assert cleaned == {"secret_version": 2, "api_secret": REDACTED_SENSITIVE}


def test_parser_evicts_deleted_resources_from_state_values() -> None:
    doc = {
        "values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket.to_delete",
                        "type": "aws_s3_bucket",
                        "name": "to_delete",
                        "values": {"acl": "public-read"},
                    }
                ]
            }
        },
        "resource_changes": [
            {
                "address": "aws_s3_bucket.to_delete",
                "type": "aws_s3_bucket",
                "name": "to_delete",
                "change": {"actions": ["delete"], "before": {"acl": "public-read"}, "after": None},
            }
        ],
    }
    assert extract_planned_resources(json.dumps(doc)) == ()


def test_auditor_wildcard_principal_gcp_iam_and_port_aware_firewalls() -> None:
    resources = (
        PlannedResourceSnapshot(
            address="aws_s3_bucket_policy.open",
            resource_type="aws_s3_bucket_policy",
            name="open",
            values={
                "policy": json.dumps(
                    {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "*"},
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::my-bucket/*",
                            }
                        ]
                    }
                )
            },
        ),
        PlannedResourceSnapshot(
            address="aws_s3_bucket_policy.conditioned",
            resource_type="aws_s3_bucket_policy",
            name="conditioned",
            values={
                "policy": json.dumps(
                    {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": "*",
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::cond-bucket/*",
                                "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
                            }
                        ]
                    }
                )
            },
        ),
        PlannedResourceSnapshot(
            address="google_storage_bucket_iam_binding.public",
            resource_type="google_storage_bucket_iam_binding",
            name="public",
            values={"members": ["allUsers", "user:alice@example.com"]},
        ),
        PlannedResourceSnapshot(
            address="google_compute_firewall.https_only",
            resource_type="google_compute_firewall",
            name="https_only",
            values={
                "direction": "INGRESS",
                "source_ranges": ["0.0.0.0/0"],
                "allow": [{"protocol": "tcp", "ports": ["443"]}],
            },
        ),
        PlannedResourceSnapshot(
            address="azurerm_network_security_rule.rdp",
            resource_type="azurerm_network_security_rule",
            name="rdp",
            values={
                "direction": "Inbound",
                "access": "Allow",
                "protocol": "Tcp",
                "source_address_prefix": "*",
                "destination_port_range": "3380-3395",
            },
        ),
    )

    report = audit_planned_resources(resources, working_dir="/ws")
    by_addr = {f.resource_address: f for f in report.findings}

    assert by_addr["aws_s3_bucket_policy.open"].rule_id == "TFG-IAM-003"
    assert by_addr["aws_s3_bucket_policy.open"].severity == Severity.CRITICAL
    assert "aws_s3_bucket_policy.conditioned" not in by_addr
    assert by_addr["google_storage_bucket_iam_binding.public"].rule_id == "TFG-IAM-003"
    assert by_addr["google_compute_firewall.https_only"].rule_id == "TFG-NET-002"
    assert by_addr["google_compute_firewall.https_only"].severity == Severity.MEDIUM
    assert by_addr["azurerm_network_security_rule.rdp"].rule_id == "TFG-NET-001"
    assert by_addr["azurerm_network_security_rule.rdp"].severity == Severity.CRITICAL


async def test_tools_reject_oversized_plan_files(tmp_path: Path) -> None:
    huge = tmp_path / "huge_plan.json"
    huge.write_text("{" + (" " * 2048) + "}", encoding="utf-8")

    runner = TerraformRunner(Settings(workspace_root=tmp_path, max_output_bytes=1024))
    drift_res = await scan_drift(".", plan_json_path="huge_plan.json", runner=runner)
    audit_res = await audit_security(".", plan_json_path="huge_plan.json", runner=runner)

    assert drift_res.error is not None
    assert "exceeding max_output_bytes" in drift_res.error
    assert audit_res.error is not None
    assert "exceeding max_output_bytes" in audit_res.error


def test_build_effective_settings_merges_cli_flags(tmp_path: Path) -> None:
    settings = build_effective_settings(
        [
            "--workspace-root",
            str(tmp_path),
            "--log-level",
            "ERROR",
            "--transport",
            "sse",
        ]
    )
    assert settings.workspace_root == tmp_path.resolve()
    assert settings.log_level == "ERROR"
    assert settings.transport == "sse"
