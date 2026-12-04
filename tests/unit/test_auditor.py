"""Unit tests for the deterministic static Terraform security auditor."""

from __future__ import annotations

from pathlib import Path

from tf_guard_mcp.core.auditor import audit_planned_resources
from tf_guard_mcp.core.parser import PlannedResourceSnapshot, extract_planned_resources
from tf_guard_mcp.models.drift import Severity

FIXTURE_PLAN = Path(__file__).parent.parent / "fixtures" / "tfplan_drift_and_findings.json"


def test_audit_fixture_detects_all_expected_violations() -> None:
    resources = extract_planned_resources(FIXTURE_PLAN.read_text(encoding="utf-8"))
    report = audit_planned_resources(resources, working_dir="/workspace/prod")

    assert report.summary.total_resources_audited == 6
    assert report.summary.passed is False
    assert report.summary.critical_count == 2  # IAM wildcard action + SSH 0.0.0.0/0
    assert report.summary.high_count == 4  # IAM resource *, S3 public ACL, S3 no SSE, RDS no enc
    assert report.summary.medium_count == 2  # HTTPS 0.0.0.0/0 + RDS deletion_protection

    rule_ids = {f.rule_id for f in report.findings}
    assert {
        "TFG-IAM-001",
        "TFG-IAM-002",
        "TFG-NET-001",
        "TFG-NET-002",
        "TFG-STG-001",
        "TFG-ENC-001",
        "TFG-RES-001",
    } == rule_ids

    # Secure bucket with separate SSE config resource must NOT trigger TFG-ENC-001
    flagged_addrs = {f.resource_address for f in report.findings}
    assert "aws_s3_bucket.secure_data" not in flagged_addrs


def test_audit_min_severity_filtering() -> None:
    resources = extract_planned_resources(FIXTURE_PLAN.read_text(encoding="utf-8"))
    report = audit_planned_resources(
        resources,
        working_dir="/workspace/prod",
        min_severity=Severity.CRITICAL,
    )
    assert all(f.severity == Severity.CRITICAL for f in report.findings)
    assert report.summary.total_findings == 2


def test_audit_multicloud_and_compliant_resources() -> None:
    resources = (
        PlannedResourceSnapshot(
            address="google_compute_firewall.allow_all",
            resource_type="google_compute_firewall",
            name="allow_all",
            values={"direction": "INGRESS", "source_ranges": ["0.0.0.0/0"]},
        ),
        PlannedResourceSnapshot(
            address="azurerm_storage_account.blob",
            resource_type="azurerm_storage_account",
            name="blob",
            values={"allow_blob_public_access": True},
        ),
        PlannedResourceSnapshot(
            address="aws_s3_bucket_public_access_block.bad",
            resource_type="aws_s3_bucket_public_access_block",
            name="bad",
            values={"block_public_acls": False, "block_public_policy": True},
        ),
        PlannedResourceSnapshot(
            address="aws_ebs_volume.unenc",
            resource_type="aws_ebs_volume",
            name="unenc",
            values={"encrypted": False},
        ),
        PlannedResourceSnapshot(
            address="google_sql_database_instance.db",
            resource_type="google_sql_database_instance",
            name="db",
            values={"deletion_protection": False},
        ),
    )

    report = audit_planned_resources(resources, working_dir="/workspace/multi")
    assert report.summary.passed is False
    assert report.summary.total_findings == 5


def test_audit_passes_for_hardened_resources() -> None:
    resources = (
        PlannedResourceSnapshot(
            address="aws_db_instance.hardened",
            resource_type="aws_db_instance",
            name="hardened",
            values={"storage_encrypted": True, "deletion_protection": True},
        ),
        PlannedResourceSnapshot(
            address="aws_iam_policy.least_priv",
            resource_type="aws_iam_policy",
            name="least_priv",
            values={
                "policy": (
                    '{"Version":"2012-10-17","Statement":['
                    '{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::b/k"}'
                    "]}"
                )
            },
        ),
    )
    report = audit_planned_resources(resources, working_dir="/workspace/hardened")
    assert report.summary.passed is True
    assert report.summary.total_findings == 0
