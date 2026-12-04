"""Unit tests for the deterministic Terraform JSON parser and sensitive redaction."""

from __future__ import annotations

from pathlib import Path

import pytest

from tf_guard_mcp.core.parser import (
    PlanParseError,
    extract_planned_resources,
    normalize_actions,
    parse_drift_report,
    redact_sensitive,
)
from tf_guard_mcp.models.drift import REDACTED_SENSITIVE, ChangeAction, Severity

FIXTURE_PLAN = Path(__file__).parent.parent / "fixtures" / "tfplan_drift_and_findings.json"


def test_parse_drift_report_redacts_sensitive_values() -> None:
    raw_json = FIXTURE_PLAN.read_text(encoding="utf-8")
    report = parse_drift_report(raw_json, working_dir="/workspace/prod")

    assert report.terraform_version == "1.9.8"
    assert report.summary.has_drift is True
    assert report.summary.total_resources == 5
    assert report.summary.replace_count == 1
    assert report.summary.create_count == 1
    assert report.summary.update_count == 1
    assert report.summary.delete_count == 1
    assert report.summary.no_op_count == 1
    assert report.summary.highest_severity == Severity.CRITICAL

    # No-op resource excluded by default
    addresses = [r.address for r in report.resources]
    assert "aws_s3_bucket.secure_data" not in addresses
    assert len(report.resources) == 4

    # Sensitive password must never appear anywhere in serialized output
    serialized = report.model_dump_json()
    assert "super-secret-db-password-123" not in serialized
    assert "old-secret-password" not in serialized
    assert REDACTED_SENSITIVE in serialized

    db_drift = next(r for r in report.resources if r.address == "aws_db_instance.primary")
    assert db_drift.action == ChangeAction.REPLACE
    assert db_drift.severity == Severity.CRITICAL
    assert db_drift.has_sensitive_changes is True


def test_parse_drift_report_include_no_op() -> None:
    raw_json = FIXTURE_PLAN.read_text(encoding="utf-8")
    report = parse_drift_report(raw_json, working_dir="/workspace/prod", include_no_op=True)
    assert len(report.resources) == 5


def test_extract_planned_resources_redacts_secrets() -> None:
    raw_json = FIXTURE_PLAN.read_text(encoding="utf-8")
    resources = extract_planned_resources(raw_json)
    assert len(resources) == 6
    db = next(r for r in resources if r.address == "aws_db_instance.primary")
    assert db.values["master_password"] == REDACTED_SENSITIVE


def test_redact_sensitive_handles_nested_structures_and_key_markers() -> None:
    val = {
        "api_token": "tok_live_12345",
        "nested": {"public": "ok", "db_secret": "s3cr3t"},
        "items": ["keep", "hide-me"],
    }
    mask = {"items": [False, True]}
    cleaned, redacted = redact_sensitive(val, mask)
    assert redacted is True
    assert cleaned == {
        "api_token": REDACTED_SENSITIVE,
        "nested": {"public": "ok", "db_secret": REDACTED_SENSITIVE},
        "items": ["keep", REDACTED_SENSITIVE],
    }


@pytest.mark.parametrize(
    ("actions", "expected"),
    [
        (["no-op"], ChangeAction.NO_OP),
        (["create"], ChangeAction.CREATE),
        (["read"], ChangeAction.READ),
        (["update"], ChangeAction.UPDATE),
        (["delete"], ChangeAction.DELETE),
        (["delete", "create"], ChangeAction.REPLACE),
        (["create", "delete"], ChangeAction.REPLACE),
    ],
)
def test_normalize_actions(actions: list[str], expected: ChangeAction) -> None:
    assert normalize_actions(actions) == expected


def test_parse_drift_report_rejects_invalid_json() -> None:
    with pytest.raises(PlanParseError, match="Invalid Terraform JSON"):
        parse_drift_report("{not valid json", working_dir="/w")

    with pytest.raises(PlanParseError, match="must be an object"):
        parse_drift_report("[]", working_dir="/w")
