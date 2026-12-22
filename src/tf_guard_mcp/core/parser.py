"""Deterministic Terraform plan/state JSON parser with sensitive value redaction."""

from __future__ import annotations

import json

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from tf_guard_mcp.models.drift import (
    REDACTED_SENSITIVE,
    AttributeDiff,
    ChangeAction,
    DriftReport,
    DriftSummary,
    JsonValue,
    ResourceDrift,
    Severity,
)

KNOWN_AFTER_APPLY = "(known after apply)"

SENSITIVE_KEY_MARKERS: tuple[str, ...] = (
    "password",
    "secret",
    "token",
    "private_key",
    "access_key",
    "api_key",
    "client_secret",
    "connection_string",
)

STATEFUL_RESOURCE_PREFIXES: tuple[str, ...] = (
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_s3_bucket",
    "aws_kms_key",
    "aws_dynamodb_table",
    "aws_ebs_volume",
    "google_sql_database_instance",
    "google_storage_bucket",
    "azurerm_mssql_database",
    "azurerm_storage_account",
)

SECURITY_RESOURCE_MARKERS: tuple[str, ...] = (
    "iam",
    "security_group",
    "firewall",
    "kms",
    "policy",
    "acl",
)

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class PlanParseError(Exception):
    """Raised when Terraform plan/state JSON cannot be deterministically parsed."""


class _RawChange(BaseModel):
    """Strict schema for a Terraform resource_changes[].change block."""

    model_config = ConfigDict(extra="ignore")

    actions: list[str] = Field(default_factory=list)
    before: dict[str, JsonValue] | None = None
    after: dict[str, JsonValue] | None = None
    after_unknown: JsonValue = None
    before_sensitive: JsonValue = None
    after_sensitive: JsonValue = None

    @field_validator("actions", mode="before")
    @classmethod
    def _coerce_null_actions(cls, value: object) -> object:
        return [] if value is None else value


class _RawResourceChange(BaseModel):
    """Strict schema for a Terraform resource_changes[] entry."""

    model_config = ConfigDict(extra="ignore")

    address: str
    module_address: str = ""
    type: str
    name: str
    provider_name: str = ""
    change: _RawChange


class _RawPlannedResource(BaseModel):
    """Strict schema for a resource entry inside planned_values or values."""

    model_config = ConfigDict(extra="ignore")

    address: str
    type: str
    name: str
    provider_name: str = ""
    values: dict[str, JsonValue] = Field(default_factory=dict)
    sensitive_values: JsonValue = None

    @field_validator("values", mode="before")
    @classmethod
    def _coerce_null_values(cls, value: object) -> object:
        return {} if value is None else value


class _RawModule(BaseModel):
    """Recursive schema for Terraform root_module / child_modules."""

    model_config = ConfigDict(extra="ignore")

    address: str = ""
    resources: list[_RawPlannedResource] = Field(default_factory=list)
    child_modules: list[_RawModule] = Field(default_factory=list)

    @field_validator("resources", "child_modules", mode="before")
    @classmethod
    def _coerce_null_lists(cls, value: object) -> object:
        return [] if value is None else value


class _RawValuesContainer(BaseModel):
    """Container for planned_values or state values."""

    model_config = ConfigDict(extra="ignore")

    root_module: _RawModule | None = None


class _RawPlanDocument(BaseModel):
    """Strict schema for ``terraform show -json`` output."""

    model_config = ConfigDict(extra="ignore")

    format_version: str = ""
    terraform_version: str = ""
    resource_changes: list[_RawResourceChange] = Field(default_factory=list)
    planned_values: _RawValuesContainer | None = None
    values: _RawValuesContainer | None = None

    @field_validator("format_version", "terraform_version", mode="before")
    @classmethod
    def _coerce_null_str(cls, value: object) -> object:
        return "" if value is None else value

    @field_validator("resource_changes", mode="before")
    @classmethod
    def _coerce_null_changes(cls, value: object) -> object:
        return [] if value is None else value


class PlannedResourceSnapshot(BaseModel):
    """Sanitized planned resource state used by the deterministic security auditor."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    address: str = Field(..., min_length=1)
    resource_type: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    provider_name: str = Field(default="")
    values: dict[str, JsonValue] = Field(default_factory=dict)


def _is_sensitive_key(key: str) -> bool:
    """Return True if an attribute key name indicates a secret/credential field."""
    lowered = key.lower()
    return any(marker in lowered for marker in SENSITIVE_KEY_MARKERS)


def redact_sensitive(
    value: JsonValue,
    sensitive_mask: JsonValue,
    *,
    key_hint: str = "",
) -> tuple[JsonValue, bool]:
    """Recursively mask sensitive values according to Terraform's sensitivity map.

    Terraform's explicit ``sensitive_mask is True`` masks any non-null value.
    Key-name heuristics apply to string values so numeric/boolean configuration
    parameters (e.g. ``token_ttl = 3600``) are not falsely masked.
    """
    if sensitive_mask is True:
        if value is None:
            return None, False
        return REDACTED_SENSITIVE, True

    if isinstance(value, str) and key_hint and _is_sensitive_key(key_hint):
        return REDACTED_SENSITIVE, True

    if isinstance(value, dict):
        mask_dict = sensitive_mask if isinstance(sensitive_mask, dict) else {}
        sanitized_dict: dict[str, JsonValue] = {}
        any_redacted = False
        for k, v in value.items():
            sub_mask = mask_dict.get(k)
            clean_v, redacted = redact_sensitive(v, sub_mask, key_hint=k)
            sanitized_dict[k] = clean_v
            any_redacted = any_redacted or redacted
        return sanitized_dict, any_redacted

    if isinstance(value, list):
        mask_list = sensitive_mask if isinstance(sensitive_mask, list) else []
        sanitized_list: list[JsonValue] = []
        any_redacted = False
        for idx, item in enumerate(value):
            sub_mask = mask_list[idx] if idx < len(mask_list) else None
            item_hint = "" if isinstance(item, dict) else key_hint
            clean_item, redacted = redact_sensitive(item, sub_mask, key_hint=item_hint)
            sanitized_list.append(clean_item)
            any_redacted = any_redacted or redacted
        return sanitized_list, any_redacted

    return value, False


def normalize_actions(actions: list[str]) -> ChangeAction:
    """Map Terraform's action list to a deterministic ``ChangeAction``."""
    action_set = set(actions)
    if action_set == {"delete", "create"}:
        return ChangeAction.REPLACE
    if "delete" in action_set:
        return ChangeAction.DELETE
    if "create" in action_set:
        return ChangeAction.CREATE
    if "update" in action_set:
        return ChangeAction.UPDATE
    if "read" in action_set:
        return ChangeAction.READ
    return ChangeAction.NO_OP


def _compute_severity(action: ChangeAction, resource_type: str) -> Severity:
    """Deterministically assign risk severity based on action and resource type."""
    lowered = resource_type.lower()
    is_stateful = any(lowered.startswith(prefix) for prefix in STATEFUL_RESOURCE_PREFIXES)
    is_security = any(marker in lowered for marker in SECURITY_RESOURCE_MARKERS)

    if action in (ChangeAction.DELETE, ChangeAction.REPLACE):
        return Severity.CRITICAL if is_stateful else Severity.HIGH
    if action == ChangeAction.UPDATE:
        return Severity.HIGH if is_security else Severity.MEDIUM
    return Severity.LOW


def _diff_dicts(
    before: dict[str, JsonValue] | None,
    after: dict[str, JsonValue] | None,
    before_sensitive: JsonValue,
    after_sensitive: JsonValue,
    after_unknown: JsonValue = None,
    prefix: str = "",
) -> tuple[list[AttributeDiff], bool]:
    """Compute sorted leaf-level attribute diffs with deterministic redaction."""
    before_map = before or {}
    after_map = after or {}
    b_sens_map = before_sensitive if isinstance(before_sensitive, dict) else {}
    a_sens_map = after_sensitive if isinstance(after_sensitive, dict) else {}
    a_unk_map = after_unknown if isinstance(after_unknown, dict) else {}

    diffs: list[AttributeDiff] = []
    has_sensitive = False
    all_keys = sorted(set(before_map.keys()) | set(after_map.keys()) | set(a_unk_map.keys()))

    for key in all_keys:
        path = f"{prefix}.{key}" if prefix else key
        raw_b = before_map.get(key)
        unk_a = True if after_unknown is True else a_unk_map.get(key)
        raw_a: JsonValue = KNOWN_AFTER_APPLY if unk_a is True else after_map.get(key)
        sens_b = True if before_sensitive is True else b_sens_map.get(key)
        sens_a = True if after_sensitive is True else a_sens_map.get(key)

        if (
            isinstance(raw_b, dict)
            and isinstance(raw_a, dict)
            and sens_b is not True
            and sens_a is not True
        ):
            nested_diffs, nested_sens = _diff_dicts(
                raw_b,
                raw_a,
                sens_b,
                sens_a,
                unk_a,
                prefix=path,
            )
            diffs.extend(nested_diffs)
            has_sensitive = has_sensitive or nested_sens
            continue

        clean_b, red_b = redact_sensitive(raw_b, sens_b, key_hint=key)
        if unk_a is True and (sens_a is True or _is_sensitive_key(key)):
            clean_a: JsonValue = REDACTED_SENSITIVE
            red_a = True
        elif unk_a is True:
            clean_a = KNOWN_AFTER_APPLY
            red_a = False
        else:
            clean_a, red_a = redact_sensitive(raw_a, sens_a, key_hint=key)

        attr_sensitive = red_b or red_a

        if raw_b != raw_a:
            has_sensitive = has_sensitive or attr_sensitive
            diffs.append(
                AttributeDiff(
                    path=path,
                    before=clean_b,
                    after=clean_a,
                    sensitive=attr_sensitive,
                )
            )

    return diffs, has_sensitive


def _parse_document(raw_json: str) -> _RawPlanDocument:
    """Decode and validate raw Terraform JSON output."""
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        msg = f"Invalid Terraform JSON output: {exc}"
        raise PlanParseError(msg) from exc

    if not isinstance(parsed, dict):
        msg = "Terraform JSON root must be an object."
        raise PlanParseError(msg)

    try:
        return _RawPlanDocument.model_validate(parsed)
    except ValidationError as exc:
        msg = f"Terraform JSON did not match expected schema: {exc}"
        raise PlanParseError(msg) from exc


def parse_drift_report(
    raw_json: str,
    *,
    working_dir: str,
    include_no_op: bool = False,
) -> DriftReport:
    """Deterministically parse ``terraform show -json`` output into a ``DriftReport``."""
    doc = _parse_document(raw_json)

    counts = {
        ChangeAction.CREATE: 0,
        ChangeAction.UPDATE: 0,
        ChangeAction.DELETE: 0,
        ChangeAction.REPLACE: 0,
        ChangeAction.NO_OP: 0,
        ChangeAction.READ: 0,
    }
    drifts: list[ResourceDrift] = []
    highest: Severity | None = None

    for item in doc.resource_changes:
        action = normalize_actions(item.change.actions)
        counts[action] += 1

        if action in (ChangeAction.NO_OP, ChangeAction.READ) and not include_no_op:
            continue

        diffs, has_sensitive = _diff_dicts(
            item.change.before,
            item.change.after,
            item.change.before_sensitive,
            item.change.after_sensitive,
            item.change.after_unknown,
        )
        severity = _compute_severity(action, item.type)

        if action not in (ChangeAction.NO_OP, ChangeAction.READ) and (
            highest is None or _SEVERITY_RANK[severity] > _SEVERITY_RANK[highest]
        ):
            highest = severity

        drifts.append(
            ResourceDrift(
                address=item.address,
                module_address=item.module_address,
                resource_type=item.type,
                name=item.name,
                provider_name=item.provider_name,
                action=action,
                severity=severity,
                attribute_diffs=tuple(diffs),
                has_sensitive_changes=has_sensitive,
            )
        )

    drifts.sort(key=lambda r: (-_SEVERITY_RANK[r.severity], r.address))
    has_drift = any(
        counts[a] > 0
        for a in (
            ChangeAction.CREATE,
            ChangeAction.UPDATE,
            ChangeAction.DELETE,
            ChangeAction.REPLACE,
        )
    )

    summary = DriftSummary(
        total_resources=len(doc.resource_changes),
        create_count=counts[ChangeAction.CREATE],
        update_count=counts[ChangeAction.UPDATE],
        delete_count=counts[ChangeAction.DELETE],
        replace_count=counts[ChangeAction.REPLACE],
        no_op_count=counts[ChangeAction.NO_OP] + counts[ChangeAction.READ],
        has_drift=has_drift,
        highest_severity=highest,
    )

    return DriftReport(
        working_dir=working_dir,
        terraform_version=doc.terraform_version,
        format_version=doc.format_version,
        summary=summary,
        resources=tuple(drifts),
    )


def _collect_module_resources(module: _RawModule) -> list[PlannedResourceSnapshot]:
    """Recursively flatten resources from a Terraform module tree with redaction."""
    collected: list[PlannedResourceSnapshot] = []
    for res in module.resources:
        clean_values, _ = redact_sensitive(res.values, res.sensitive_values)
        sanitized_map = clean_values if isinstance(clean_values, dict) else {}
        collected.append(
            PlannedResourceSnapshot(
                address=res.address,
                resource_type=res.type,
                name=res.name,
                provider_name=res.provider_name,
                values=sanitized_map,
            )
        )
    for child in module.child_modules:
        collected.extend(_collect_module_resources(child))
    return collected


def extract_planned_resources(raw_json: str) -> tuple[PlannedResourceSnapshot, ...]:
    """Extract all planned or current resources with sensitive values redacted.

    Prefers ``planned_values`` over ``values``, merges ``resource_changes[].change.after``
    for newly planned resources, and explicitly evicts resources scheduled for deletion.
    """
    doc = _parse_document(raw_json)
    by_address: dict[str, PlannedResourceSnapshot] = {}

    has_planned_values = doc.planned_values is not None
    primary_container = doc.planned_values if has_planned_values else doc.values
    if primary_container is not None and primary_container.root_module is not None:
        for snap in _collect_module_resources(primary_container.root_module):
            by_address[snap.address] = snap

    for item in doc.resource_changes:
        action = normalize_actions(item.change.actions)
        if action == ChangeAction.DELETE:
            by_address.pop(item.address, None)
            continue
        if item.change.after is not None and (
            not has_planned_values or item.address not in by_address
        ):
            clean_after, _ = redact_sensitive(item.change.after, item.change.after_sensitive)
            sanitized_map = clean_after if isinstance(clean_after, dict) else {}
            by_address[item.address] = PlannedResourceSnapshot(
                address=item.address,
                resource_type=item.type,
                name=item.name,
                provider_name=item.provider_name,
                values=sanitized_map,
            )

    return tuple(sorted(by_address.values(), key=lambda r: r.address))
