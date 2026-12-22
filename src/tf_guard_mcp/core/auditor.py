"""Deterministic static security auditor for planned Terraform resource states."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from tf_guard_mcp.models.drift import JsonValue, Severity
from tf_guard_mcp.models.security import (
    AuditReport,
    AuditSummary,
    PolicyCategory,
    PolicyRule,
    SecurityFinding,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from tf_guard_mcp.core.parser import PlannedResourceSnapshot

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

SENSITIVE_ADMIN_PORTS: frozenset[int] = frozenset({22, 3389, 3306, 5432, 6379, 27017, 1433})
PUBLIC_CIDRS: frozenset[str] = frozenset({"0.0.0.0/0", "::/0", "*", "internet"})
PUBLIC_S3_ACLS: frozenset[str] = frozenset(
    {"public-read", "public-read-write", "authenticated-read", "website"}
)
GCP_PUBLIC_IAM_MEMBERS: frozenset[str] = frozenset({"allUsers", "allAuthenticatedUsers"})

RULE_IAM_WILDCARD_ACTION = PolicyRule(
    rule_id="TFG-IAM-001",
    title="IAM policy allows wildcard action",
    category=PolicyCategory.IAM,
    severity=Severity.CRITICAL,
    description=(
        "An IAM policy statement with Effect=Allow grants '*' or '<service>:*' actions, "
        "violating least-privilege access."
    ),
    remediation="Replace wildcard actions with explicit least-privilege API actions.",
)

RULE_IAM_WILDCARD_RESOURCE = PolicyRule(
    rule_id="TFG-IAM-002",
    title="IAM policy allows wildcard resource",
    category=PolicyCategory.IAM,
    severity=Severity.HIGH,
    description=(
        "An IAM policy statement with Effect=Allow scopes Resource to '*', granting access "
        "across all resources in the account."
    ),
    remediation="Restrict Resource ARNs to specific target resources or path prefixes.",
)

RULE_IAM_PUBLIC_PRINCIPAL = PolicyRule(
    rule_id="TFG-IAM-003",
    title="IAM policy or binding grants public/anonymous principal access",
    category=PolicyCategory.IAM,
    severity=Severity.CRITICAL,
    description=(
        "An IAM resource/trust policy grants Effect=Allow to Principal '*' without conditions, "
        "or a GCP IAM binding grants access to 'allUsers' / 'allAuthenticatedUsers'."
    ),
    remediation=(
        "Scope Principal to explicit account/role ARNs (with Condition guards) and remove "
        "'allUsers' / 'allAuthenticatedUsers' bindings."
    ),
)

RULE_NET_PUBLIC_ADMIN_INGRESS = PolicyRule(
    rule_id="TFG-NET-001",
    title="Public ingress open on administrative or database port",
    category=PolicyCategory.NETWORK,
    severity=Severity.CRITICAL,
    description=(
        "A firewall or security group permits public internet ingress to sensitive "
        "administrative/database ports or all ports."
    ),
    remediation=(
        "Restrict ingress CIDR blocks to corporate VPNs, bastion hosts, or private subnets."
    ),
)

RULE_NET_PUBLIC_INGRESS = PolicyRule(
    rule_id="TFG-NET-002",
    title="Public internet ingress rule detected",
    category=PolicyCategory.NETWORK,
    severity=Severity.MEDIUM,
    description="A security group or firewall allows ingress from 0.0.0.0/0 or ::/0.",
    remediation="Confirm public exposure is intentional and fronted by WAF/load balancer controls.",
)

RULE_STG_PUBLIC_BUCKET = PolicyRule(
    rule_id="TFG-STG-001",
    title="Public storage bucket exposure enabled",
    category=PolicyCategory.STORAGE,
    severity=Severity.HIGH,
    description="A storage bucket grants public ACL access or disables public access block guards.",
    remediation="Set private ACLs and enable all S3/Blob public access block protections.",
)

RULE_ENC_UNENCRYPTED_RESOURCE = PolicyRule(
    rule_id="TFG-ENC-001",
    title="Storage or database encryption disabled",
    category=PolicyCategory.ENCRYPTION,
    severity=Severity.HIGH,
    description=(
        "A stateful storage volume, bucket, or database does not enable encryption at rest."
    ),
    remediation="Enable encryption at rest using a KMS/CMK key.",
)

RULE_RES_DELETION_PROTECTION = PolicyRule(
    rule_id="TFG-RES-001",
    title="Database deletion protection disabled",
    category=PolicyCategory.RESILIENCE,
    severity=Severity.MEDIUM,
    description="A managed database instance does not have deletion_protection enabled.",
    remediation="Set deletion_protection = true on production database resources.",
)

POLICY_RULES: tuple[PolicyRule, ...] = (
    RULE_IAM_WILDCARD_ACTION,
    RULE_IAM_WILDCARD_RESOURCE,
    RULE_IAM_PUBLIC_PRINCIPAL,
    RULE_NET_PUBLIC_ADMIN_INGRESS,
    RULE_NET_PUBLIC_INGRESS,
    RULE_STG_PUBLIC_BUCKET,
    RULE_ENC_UNENCRYPTED_RESOURCE,
    RULE_RES_DELETION_PROTECTION,
)

_AWS_IAM_POLICY_TYPES: frozenset[str] = frozenset(
    {
        "aws_iam_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_iam_group_policy",
        "aws_iam_role",
        "aws_s3_bucket_policy",
        "aws_kms_key",
        "aws_sns_topic_policy",
        "aws_sqs_queue_policy",
        "aws_iam_policy_document",
    }
)


def _as_str_list(value: JsonValue) -> list[str]:
    """Normalize a JSON string or list of strings into a list of strings."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _parse_policy_statements(policy_value: JsonValue) -> list[dict[str, JsonValue]]:
    """Extract IAM policy Statement objects from a JSON string or parsed dict."""
    raw_doc: JsonValue = policy_value
    if isinstance(policy_value, str):
        try:
            raw_doc = json.loads(policy_value)
        except json.JSONDecodeError:
            return []

    if not isinstance(raw_doc, dict):
        return []

    statements = raw_doc.get("Statement")
    if isinstance(statements, dict):
        return [statements]
    if isinstance(statements, list):
        return [stmt for stmt in statements if isinstance(stmt, dict)]
    return []


def _has_wildcard_principal(principal: JsonValue) -> bool:
    """Return True if an AWS IAM Principal field grants '*' access."""
    if principal == "*":
        return True
    if isinstance(principal, list):
        return "*" in principal
    if isinstance(principal, dict):
        for val in principal.values():
            if val == "*" or (isinstance(val, list) and "*" in val):
                return True
    return False


def _audit_iam_resource(resource: PlannedResourceSnapshot) -> list[SecurityFinding]:
    """Check AWS and GCP IAM resources for wildcards and anonymous/public principals."""
    findings: list[SecurityFinding] = []
    rtype = resource.resource_type
    vals = resource.values

    # GCP IAM bindings / members / policies granting allUsers or allAuthenticatedUsers
    if rtype.startswith("google_") and (
        "_iam_binding" in rtype or "_iam_member" in rtype or "_iam_policy" in rtype
    ):
        members = _as_str_list(vals.get("members")) + _as_str_list(vals.get("member"))
        policy_data = vals.get("policy_data")
        if isinstance(policy_data, str):
            try:
                parsed_gcp = json.loads(policy_data)
            except json.JSONDecodeError:
                parsed_gcp = None
            if isinstance(parsed_gcp, dict):
                bindings = parsed_gcp.get("bindings")
                if isinstance(bindings, list):
                    for binding in bindings:
                        if isinstance(binding, dict):
                            members.extend(_as_str_list(binding.get("members")))
        public_members = sorted(set(members) & GCP_PUBLIC_IAM_MEMBERS)
        if public_members:
            if "policy_data" in vals:
                attr_name = "policy_data"
            elif "members" in vals:
                attr_name = "members"
            else:
                attr_name = "member"
            findings.append(
                SecurityFinding(
                    rule_id=RULE_IAM_PUBLIC_PRINCIPAL.rule_id,
                    title=RULE_IAM_PUBLIC_PRINCIPAL.title,
                    category=RULE_IAM_PUBLIC_PRINCIPAL.category,
                    severity=RULE_IAM_PUBLIC_PRINCIPAL.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path=attr_name,
                    evidence=f"Public GCP IAM principal(s) bound: {', '.join(public_members)}",
                    remediation=RULE_IAM_PUBLIC_PRINCIPAL.remediation,
                )
            )
        return findings

    if rtype not in _AWS_IAM_POLICY_TYPES:
        return findings

    policy_raw = vals.get("policy") or vals.get("assume_role_policy") or vals.get("json")
    statements = _parse_policy_statements(policy_raw)

    inline_policies = vals.get("inline_policy")
    if isinstance(inline_policies, list):
        for inline in inline_policies:
            if isinstance(inline, dict):
                statements.extend(_parse_policy_statements(inline.get("policy")))

    if not statements:
        raw_blocks = vals.get("statement")
        if isinstance(raw_blocks, list):
            for block in raw_blocks:
                if isinstance(block, dict):
                    principals = block.get("principals")
                    mapped_principal: JsonValue = None
                    if isinstance(principals, list):
                        for p in principals:
                            if isinstance(p, dict) and "*" in _as_str_list(p.get("identifiers")):
                                mapped_principal = "*"
                    statements.append(
                        {
                            "Effect": block.get("effect", "Allow"),
                            "Action": block.get("actions", []),
                            "Resource": block.get("resources", []),
                            "Principal": mapped_principal,
                            "Condition": block.get("condition"),
                        }
                    )

    for idx, stmt in enumerate(statements):
        effect = stmt.get("Effect")
        if isinstance(effect, str) and effect.lower() != "allow":
            continue

        actions = _as_str_list(stmt.get("Action"))
        wildcard_actions = [a for a in actions if a == "*" or a.endswith(":*")]
        if wildcard_actions:
            findings.append(
                SecurityFinding(
                    rule_id=RULE_IAM_WILDCARD_ACTION.rule_id,
                    title=RULE_IAM_WILDCARD_ACTION.title,
                    category=RULE_IAM_WILDCARD_ACTION.category,
                    severity=RULE_IAM_WILDCARD_ACTION.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path=f"policy.Statement[{idx}].Action",
                    evidence=f"Wildcard actions allowed: {', '.join(wildcard_actions)}",
                    remediation=RULE_IAM_WILDCARD_ACTION.remediation,
                )
            )

        resources = _as_str_list(stmt.get("Resource"))
        if "*" in resources:
            findings.append(
                SecurityFinding(
                    rule_id=RULE_IAM_WILDCARD_RESOURCE.rule_id,
                    title=RULE_IAM_WILDCARD_RESOURCE.title,
                    category=RULE_IAM_WILDCARD_RESOURCE.category,
                    severity=RULE_IAM_WILDCARD_RESOURCE.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path=f"policy.Statement[{idx}].Resource",
                    evidence="Resource is set to '*'",
                    remediation=RULE_IAM_WILDCARD_RESOURCE.remediation,
                )
            )

        condition = stmt.get("Condition")
        has_condition = bool(condition) and condition != [] and condition != {}
        if _has_wildcard_principal(stmt.get("Principal")) and not has_condition:
            findings.append(
                SecurityFinding(
                    rule_id=RULE_IAM_PUBLIC_PRINCIPAL.rule_id,
                    title=RULE_IAM_PUBLIC_PRINCIPAL.title,
                    category=RULE_IAM_PUBLIC_PRINCIPAL.category,
                    severity=RULE_IAM_PUBLIC_PRINCIPAL.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path=f"policy.Statement[{idx}].Principal",
                    evidence="Principal allows '*' without any Condition block",
                    remediation=RULE_IAM_PUBLIC_PRINCIPAL.remediation,
                )
            )

    return findings


def _port_range_exposes_admin(from_port: JsonValue, to_port: JsonValue, protocol: str) -> bool:
    """Return True if a port range exposes all traffic or any sensitive admin/DB port."""
    if protocol.lower() in ("-1", "all", "*"):
        return True
    if (
        isinstance(from_port, bool)
        or isinstance(to_port, bool)
        or not isinstance(from_port, int)
        or not isinstance(to_port, int)
    ):
        return False
    if from_port <= 0 and to_port <= 0:
        return True
    low, high = min(from_port, to_port), max(from_port, to_port)
    return any(low <= port <= high for port in SENSITIVE_ADMIN_PORTS)


def _port_spec_exposes_admin(port_spec: str) -> bool:
    """Parse a GCP/Azure port string ('22', '80-443', '*') and check against admin ports."""
    cleaned = port_spec.strip()
    if cleaned in ("*", "0-65535"):
        return True
    if "-" in cleaned:
        parts = cleaned.split("-", 1)
        if parts[0].isdigit() and parts[1].isdigit():
            low, high = min(int(parts[0]), int(parts[1])), max(int(parts[0]), int(parts[1]))
            return any(low <= port <= high for port in SENSITIVE_ADMIN_PORTS)
        return False
    if cleaned.isdigit():
        return int(cleaned) in SENSITIVE_ADMIN_PORTS
    return False


def _check_ingress_rule(
    resource: PlannedResourceSnapshot,
    *,
    cidrs: list[str],
    from_port: JsonValue,
    to_port: JsonValue,
    protocol: str,
    attr_path: str,
) -> list[SecurityFinding]:
    """Emit network exposure findings for a single ingress rule."""
    public_hits = [c for c in cidrs if c.lower() in PUBLIC_CIDRS]
    if not public_hits:
        return []

    rule = (
        RULE_NET_PUBLIC_ADMIN_INGRESS
        if _port_range_exposes_admin(from_port, to_port, protocol)
        else RULE_NET_PUBLIC_INGRESS
    )
    evidence = (
        f"Public CIDRs {public_hits} allowed on ports {from_port}-{to_port} (protocol={protocol})"
    )

    return [
        SecurityFinding(
            rule_id=rule.rule_id,
            title=rule.title,
            category=rule.category,
            severity=rule.severity,
            resource_address=resource.address,
            resource_type=resource.resource_type,
            attribute_path=attr_path,
            evidence=evidence,
            remediation=rule.remediation,
        )
    ]


def _audit_network_resource(resource: PlannedResourceSnapshot) -> list[SecurityFinding]:
    """Audit AWS, GCP, and Azure network security resources for public exposure."""
    findings: list[SecurityFinding] = []
    rtype = resource.resource_type
    vals = resource.values

    if rtype == "aws_security_group":
        ingress_blocks = vals.get("ingress")
        if isinstance(ingress_blocks, list):
            for idx, rule_obj in enumerate(ingress_blocks):
                if not isinstance(rule_obj, dict):
                    continue
                cidrs = _as_str_list(rule_obj.get("cidr_blocks")) + _as_str_list(
                    rule_obj.get("ipv6_cidr_blocks")
                )
                proto = str(rule_obj.get("protocol", "-1"))
                findings.extend(
                    _check_ingress_rule(
                        resource,
                        cidrs=cidrs,
                        from_port=rule_obj.get("from_port"),
                        to_port=rule_obj.get("to_port"),
                        protocol=proto,
                        attr_path=f"ingress[{idx}]",
                    )
                )

    elif rtype in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
        rule_type = vals.get("type", "ingress")
        if rtype == "aws_vpc_security_group_ingress_rule" or rule_type == "ingress":
            cidrs = (
                _as_str_list(vals.get("cidr_blocks"))
                + _as_str_list(vals.get("ipv6_cidr_blocks"))
                + _as_str_list(vals.get("cidr_ipv4"))
                + _as_str_list(vals.get("cidr_ipv6"))
            )
            proto = str(vals.get("protocol") or vals.get("ip_protocol") or "-1")
            findings.extend(
                _check_ingress_rule(
                    resource,
                    cidrs=cidrs,
                    from_port=vals.get("from_port"),
                    to_port=vals.get("to_port"),
                    protocol=proto,
                    attr_path="cidr_blocks",
                )
            )

    elif rtype == "google_compute_firewall":
        if vals.get("disabled") is True:
            return findings
        direction = str(vals.get("direction", "INGRESS")).upper()
        source_ranges = _as_str_list(vals.get("source_ranges"))
        public_hits = [c for c in source_ranges if c.lower() in PUBLIC_CIDRS]
        allow_blocks = vals.get("allow")
        deny_blocks = vals.get("deny")
        has_allow = isinstance(allow_blocks, list) and bool(allow_blocks)
        has_deny = isinstance(deny_blocks, list) and bool(deny_blocks)
        if direction == "INGRESS" and public_hits and not (has_deny and not has_allow):
            exposes_admin = False
            if not isinstance(allow_blocks, list) or not allow_blocks:
                exposes_admin = True
            else:
                for blk in allow_blocks:
                    if not isinstance(blk, dict):
                        continue
                    proto = str(blk.get("protocol", "all")).lower()
                    ports = _as_str_list(blk.get("ports"))
                    if (
                        proto == "all"
                        or not ports
                        or any(_port_spec_exposes_admin(p) for p in ports)
                    ):
                        exposes_admin = True
                        break

            rule = RULE_NET_PUBLIC_ADMIN_INGRESS if exposes_admin else RULE_NET_PUBLIC_INGRESS
            findings.append(
                SecurityFinding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    category=rule.category,
                    severity=rule.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path="source_ranges",
                    evidence=f"Public source_ranges configured: {public_hits}",
                    remediation=rule.remediation,
                )
            )

    elif rtype == "azurerm_network_security_rule":
        findings.extend(_audit_azure_nsg_rule(resource, vals, attr_path="source_address_prefix"))

    elif rtype == "azurerm_network_security_group":
        security_rules = vals.get("security_rule")
        if isinstance(security_rules, list):
            for idx, rule_obj in enumerate(security_rules):
                if isinstance(rule_obj, dict):
                    findings.extend(
                        _audit_azure_nsg_rule(
                            resource,
                            rule_obj,
                            attr_path=f"security_rule[{idx}]",
                        )
                    )

    return findings


def _audit_azure_nsg_rule(
    resource: PlannedResourceSnapshot,
    rule_vals: dict[str, JsonValue],
    *,
    attr_path: str,
) -> list[SecurityFinding]:
    """Audit a standalone or inline Azure NSG rule for public inbound exposure."""
    direction = str(rule_vals.get("direction", "")).lower()
    access = str(rule_vals.get("access", "")).lower()
    if direction != "inbound" or access != "allow":
        return []

    sources = _as_str_list(rule_vals.get("source_address_prefix")) + _as_str_list(
        rule_vals.get("source_address_prefixes")
    )
    public_hits = [s for s in sources if s.lower() in PUBLIC_CIDRS]
    if not public_hits:
        return []

    ports = _as_str_list(rule_vals.get("destination_port_range")) + _as_str_list(
        rule_vals.get("destination_port_ranges")
    )
    proto = str(rule_vals.get("protocol", "*"))
    exposes_admin = proto == "*" or not ports or any(_port_spec_exposes_admin(p) for p in ports)
    rule = RULE_NET_PUBLIC_ADMIN_INGRESS if exposes_admin else RULE_NET_PUBLIC_INGRESS
    return [
        SecurityFinding(
            rule_id=rule.rule_id,
            title=rule.title,
            category=rule.category,
            severity=rule.severity,
            resource_address=resource.address,
            resource_type=resource.resource_type,
            attribute_path=attr_path,
            evidence=f"Public Azure NSG inbound source {public_hits} on ports {ports}",
            remediation=rule.remediation,
        )
    ]


def _audit_storage_and_encryption(
    resource: PlannedResourceSnapshot,
    encrypted_bucket_refs: set[str],
) -> list[SecurityFinding]:
    """Audit storage public access, encryption at rest, and database deletion protection."""
    findings: list[SecurityFinding] = []
    rtype = resource.resource_type
    vals = resource.values

    if rtype in ("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl = vals.get("acl")
        if isinstance(acl, str) and acl.lower() in PUBLIC_S3_ACLS:
            findings.append(
                SecurityFinding(
                    rule_id=RULE_STG_PUBLIC_BUCKET.rule_id,
                    title=RULE_STG_PUBLIC_BUCKET.title,
                    category=RULE_STG_PUBLIC_BUCKET.category,
                    severity=RULE_STG_PUBLIC_BUCKET.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path="acl",
                    evidence=f"Public S3 ACL configured: '{acl}'",
                    remediation=RULE_STG_PUBLIC_BUCKET.remediation,
                )
            )

    if rtype == "aws_s3_bucket_public_access_block":
        public_flags = (
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets",
        )
        findings.extend(
            SecurityFinding(
                rule_id=RULE_STG_PUBLIC_BUCKET.rule_id,
                title=RULE_STG_PUBLIC_BUCKET.title,
                category=RULE_STG_PUBLIC_BUCKET.category,
                severity=RULE_STG_PUBLIC_BUCKET.severity,
                resource_address=resource.address,
                resource_type=rtype,
                attribute_path=flag,
                evidence=f"{flag} is explicitly set to false",
                remediation=RULE_STG_PUBLIC_BUCKET.remediation,
            )
            for flag in public_flags
            if vals.get(flag) is False
        )

    if rtype == "aws_s3_bucket":
        sse = vals.get("server_side_encryption_configuration")
        candidates = {
            v
            for v in (vals.get("bucket"), vals.get("id"), resource.address, resource.name)
            if isinstance(v, str) and v
        }
        has_external_sse = bool(candidates & encrypted_bucket_refs)
        if not sse and not has_external_sse:
            findings.append(
                SecurityFinding(
                    rule_id=RULE_ENC_UNENCRYPTED_RESOURCE.rule_id,
                    title=RULE_ENC_UNENCRYPTED_RESOURCE.title,
                    category=RULE_ENC_UNENCRYPTED_RESOURCE.category,
                    severity=RULE_ENC_UNENCRYPTED_RESOURCE.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path="server_side_encryption_configuration",
                    evidence="S3 bucket has no server-side encryption configuration",
                    remediation=RULE_ENC_UNENCRYPTED_RESOURCE.remediation,
                )
            )

    if rtype == "azurerm_storage_account":
        if vals.get("allow_blob_public_access") is True:
            findings.append(
                SecurityFinding(
                    rule_id=RULE_STG_PUBLIC_BUCKET.rule_id,
                    title=RULE_STG_PUBLIC_BUCKET.title,
                    category=RULE_STG_PUBLIC_BUCKET.category,
                    severity=RULE_STG_PUBLIC_BUCKET.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path="allow_blob_public_access",
                    evidence="allow_blob_public_access is set to true",
                    remediation=RULE_STG_PUBLIC_BUCKET.remediation,
                )
            )
        if vals.get("allow_nested_items_to_be_public") is True:
            findings.append(
                SecurityFinding(
                    rule_id=RULE_STG_PUBLIC_BUCKET.rule_id,
                    title=RULE_STG_PUBLIC_BUCKET.title,
                    category=RULE_STG_PUBLIC_BUCKET.category,
                    severity=RULE_STG_PUBLIC_BUCKET.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path="allow_nested_items_to_be_public",
                    evidence="allow_nested_items_to_be_public is set to true",
                    remediation=RULE_STG_PUBLIC_BUCKET.remediation,
                )
            )

    if rtype == "aws_ebs_volume" and vals.get("encrypted") is not True:
        findings.append(
            SecurityFinding(
                rule_id=RULE_ENC_UNENCRYPTED_RESOURCE.rule_id,
                title=RULE_ENC_UNENCRYPTED_RESOURCE.title,
                category=RULE_ENC_UNENCRYPTED_RESOURCE.category,
                severity=RULE_ENC_UNENCRYPTED_RESOURCE.severity,
                resource_address=resource.address,
                resource_type=rtype,
                attribute_path="encrypted",
                evidence=f"EBS volume encrypted={vals.get('encrypted')!r}",
                remediation=RULE_ENC_UNENCRYPTED_RESOURCE.remediation,
            )
        )

    if rtype in ("aws_db_instance", "aws_rds_cluster"):
        if vals.get("storage_encrypted") is not True:
            findings.append(
                SecurityFinding(
                    rule_id=RULE_ENC_UNENCRYPTED_RESOURCE.rule_id,
                    title=RULE_ENC_UNENCRYPTED_RESOURCE.title,
                    category=RULE_ENC_UNENCRYPTED_RESOURCE.category,
                    severity=RULE_ENC_UNENCRYPTED_RESOURCE.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path="storage_encrypted",
                    evidence=f"RDS storage_encrypted={vals.get('storage_encrypted')!r}",
                    remediation=RULE_ENC_UNENCRYPTED_RESOURCE.remediation,
                )
            )
        if vals.get("deletion_protection") is not True:
            findings.append(
                SecurityFinding(
                    rule_id=RULE_RES_DELETION_PROTECTION.rule_id,
                    title=RULE_RES_DELETION_PROTECTION.title,
                    category=RULE_RES_DELETION_PROTECTION.category,
                    severity=RULE_RES_DELETION_PROTECTION.severity,
                    resource_address=resource.address,
                    resource_type=rtype,
                    attribute_path="deletion_protection",
                    evidence=f"RDS deletion_protection={vals.get('deletion_protection')!r}",
                    remediation=RULE_RES_DELETION_PROTECTION.remediation,
                )
            )

    if rtype == "google_sql_database_instance" and vals.get("deletion_protection") is not True:
        findings.append(
            SecurityFinding(
                rule_id=RULE_RES_DELETION_PROTECTION.rule_id,
                title=RULE_RES_DELETION_PROTECTION.title,
                category=RULE_RES_DELETION_PROTECTION.category,
                severity=RULE_RES_DELETION_PROTECTION.severity,
                resource_address=resource.address,
                resource_type=rtype,
                attribute_path="deletion_protection",
                evidence=f"Cloud SQL deletion_protection={vals.get('deletion_protection')!r}",
                remediation=RULE_RES_DELETION_PROTECTION.remediation,
            )
        )

    return findings


def audit_planned_resources(
    resources: Sequence[PlannedResourceSnapshot],
    *,
    working_dir: str,
    min_severity: Severity = Severity.LOW,
) -> AuditReport:
    """Run all deterministic static security policies against planned Terraform resources."""
    encrypted_bucket_refs: set[str] = set()
    for res in resources:
        if res.resource_type == "aws_s3_bucket_server_side_encryption_configuration":
            bucket_ref = res.values.get("bucket")
            if isinstance(bucket_ref, str) and bucket_ref:
                encrypted_bucket_refs.add(bucket_ref)
            encrypted_bucket_refs.add(res.name)

    all_findings: list[SecurityFinding] = []
    for res in resources:
        all_findings.extend(_audit_iam_resource(res))
        all_findings.extend(_audit_network_resource(res))
        all_findings.extend(_audit_storage_and_encryption(res, encrypted_bucket_refs))

    min_rank = _SEVERITY_RANK[min_severity]
    filtered = [f for f in all_findings if _SEVERITY_RANK[f.severity] >= min_rank]
    filtered.sort(
        key=lambda f: (-_SEVERITY_RANK[f.severity], f.rule_id, f.resource_address, f.attribute_path)
    )

    critical_count = sum(1 for f in filtered if f.severity == Severity.CRITICAL)
    high_count = sum(1 for f in filtered if f.severity == Severity.HIGH)
    medium_count = sum(1 for f in filtered if f.severity == Severity.MEDIUM)
    low_count = sum(1 for f in filtered if f.severity == Severity.LOW)

    summary = AuditSummary(
        total_resources_audited=len(resources),
        total_findings=len(filtered),
        critical_count=critical_count,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        passed=(critical_count == 0 and high_count == 0),
    )

    return AuditReport(
        working_dir=working_dir,
        summary=summary,
        findings=tuple(filtered),
        rules_evaluated=POLICY_RULES,
    )
