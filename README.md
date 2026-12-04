# `tf-guard-mcp`

A production-grade, read-only **Model Context Protocol (MCP)** server in Python that gives AI coding agents (Antigravity, Claude Code, Cursor, Gemini CLI) deterministic Terraform drift detection, static least-privilege security auditing, and isolated sandbox patch validation.

---

## Why `tf-guard-mcp`?

LLMs should never guess infrastructure diffs or mutate live cloud state directly. `tf-guard-mcp` wraps official Terraform JSON outputs and deterministic static analyzers behind frozen **Pydantic v2** schemas with strict security guardrails:

- **Read-Only by Construction:** Mutating subcommands (`apply`, `destroy`, `import`, `taint`, `state`, `force-unlock`) and mutating flags (`-destroy`, `-auto-approve`, `-lock=true`) are hard-blocked at the subprocess runner boundary. Every `plan` enforces `-lock=false -input=false`.
- **Sensitive Value Redaction:** Recursively masks `before_sensitive`, `after_sensitive`, `sensitive_values`, and secret-like attribute names (`password`, `secret`, `token`, `private_key`, etc.) as `"[REDACTED_SENSITIVE]"` before anything reaches the MCP client.
- **Path Traversal Guard:** Every `working_dir` and file path is resolved via `Path.resolve()` and verified to stay strictly inside `TF_GUARD_WORKSPACE_ROOT`.
- **Isolated Patch Sandbox:** `validate_patch` copies `.tf` sources into a fresh `tempfile.TemporaryDirectory()`, applies unified diffs strictly to `.tf`/`.tf.json` files, runs `terraform init -backend=false` + `terraform validate -json`, and never mutates your real workspace.
- **Stdout Purity:** All `structlog` JSON telemetry writes exclusively to `sys.stderr`, preserving `sys.stdout` solely for JSON-RPC MCP framing.

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Coding Agent<br/>(Antigravity / Claude Code / Cursor)"]
    MCP["tf-guard-mcp<br/>MCPServer (stdio / sse)"]
    Tools["MCP Tools<br/>scan_drift | audit_security | validate_patch"]
    Runner["core/runner.py<br/>Allowlisted Async Subprocess"]
    Parser["core/parser.py<br/>Deterministic JSON Parser + Redactor"]
    Auditor["core/auditor.py<br/>Static Security Policy Engine"]
    Sandbox["core/sandbox.py<br/>Isolated Temp-Dir Patch Validator"]
    TF["Terraform CLI<br/>(plan -lock=false / show -json / validate)"]

    Agent <-->|"JSON-RPC (stdio)"| MCP
    MCP --> Tools
    Tools --> Runner
    Tools --> Parser
    Tools --> Auditor
    Tools --> Sandbox
    Sandbox --> Runner
    Runner -->|"Read-Only + Timeout"| TF
```

---

## Installation & MCP Client Configuration

Requires **Python 3.12+** and [`uv`](https://docs.astral.sh/uv/). Terraform CLI is required for live `plan`/`validate` execution (offline `plan_json_path` inspection works without the Terraform binary installed).

### Using `uvx` (Recommended)

#### Antigravity / Cursor / Claude Code (`mcp.json`)

```json
{
  "mcpServers": {
    "tf-guard-mcp": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/NicolaM99/tf-guard-mcp.git",
        "tf-guard-mcp",
        "--workspace-root",
        "/path/to/your/terraform/repo"
      ],
      "env": {
        "TF_GUARD_LOG_LEVEL": "INFO",
        "TF_GUARD_COMMAND_TIMEOUT_SECONDS": "120"
      }
    }
  }
}
```

#### Local Development Checkout

```bash
git clone https://github.com/NicolaM99/tf-guard-mcp.git
cd tf-guard-mcp
uv sync --python 3.12
uv run tf-guard-mcp --workspace-root /path/to/your/terraform/repo
```

---

## MCP Tools Reference

All tools are registered with `read_only_hint=True`, `destructive_hint=False`, and `idempotent_hint=True`.

### 1. `scan_drift`

Deterministically inspects Terraform planned changes and infrastructure drift (`create`, `update`, `delete`, `replace`) with sensitive values masked.

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `working_dir` | `str` | *required* | Workspace-relative or allowed absolute directory path. |
| `plan_json_path` | `str \| null` | `null` | Optional path to a pre-generated `terraform show -json` file (enables offline analysis). |
| `include_no_op` | `bool` | `false` | Include unchanged (`no-op` / `read`) resources in the returned list. |

**Returns:** `DriftReport` (`summary`, `resources[]` sorted by severity, `terraform_version`, `error`).

---

### 2. `audit_security`

Evaluates planned Terraform resources against deterministic least-privilege and cloud-hardening rules.

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `working_dir` | `str` | *required* | Workspace-relative or allowed absolute directory path. |
| `plan_json_path` | `str \| null` | `null` | Optional path to a pre-generated `terraform show -json` file. |
| `min_severity` | `"low" \| "medium" \| "high" \| "critical"` | `"low"` | Minimum severity threshold for returned findings. |

**Returns:** `AuditReport` (`summary.passed`, counts by severity, `findings[]`, `rules_evaluated[]`, `error`).

#### Built-In Policy Catalog

| Rule ID | Category | Severity | Check |
| :--- | :--- | :--- | :--- |
| `TFG-IAM-001` | IAM | `CRITICAL` | Wildcard IAM action (`*` or `service:*`) with `Effect = Allow` |
| `TFG-IAM-002` | IAM | `HIGH` | Wildcard IAM resource (`*`) with `Effect = Allow` |
| `TFG-NET-001` | Network | `CRITICAL` | `0.0.0.0/0` or `::/0` ingress on admin/DB ports (22, 3389, 5432, 3306, 6379, 27017, 1433) or all ports |
| `TFG-NET-002` | Network | `MEDIUM` | Public internet ingress (`0.0.0.0/0` or `::/0`) on non-admin ports |
| `TFG-STG-001` | Storage | `HIGH` | Public S3 ACLs, disabled S3 Public Access Block flags, or Azure public blob access |
| `TFG-ENC-001` | Encryption | `HIGH` | Unencrypted S3 buckets, EBS volumes, or RDS instances/clusters |
| `TFG-RES-001` | Resilience | `MEDIUM` | Missing `deletion_protection = true` on AWS RDS or GCP Cloud SQL instances |

> **Scope note (v0.1.0):** The built-in ruleset focuses on IAM `Action`/`Resource` wildcards, network ingress CIDRs, storage public access, encryption at rest, and database deletion protection. Wildcard `Principal: "*"` statements and GCP `allUsers` / `allAuthenticatedUsers` IAM bindings are not yet evaluated.

---

### 3. `validate_patch`

Applies a proposed unified diff to `.tf` / `.tf.json` files inside an isolated temporary directory, runs `terraform init -backend=false` and `terraform validate -json`, and optionally executes a read-only `terraform plan -lock=false`.

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `working_dir` | `str` | *required* | Target Terraform module directory inside `workspace_root`. |
| `unified_diff` | `str` | *required* | Standard unified diff targeting `.tf` or `.tf.json` files. |
| `run_plan` | `bool` | `false` | Execute read-only `terraform plan -lock=false` after validation passes. |
| `state_fixture_path` | `str \| null` | `null` | Optional local `.tfstate` fixture copied into the sandbox for planning. |

**Returns:** `ValidationResult` (`valid`, `init_succeeded`, `validate_succeeded`, `plan_succeeded`, `applied_files`, `diagnostics[]`, `drift_report`, `error`).

> **Offline / CI note:** `terraform init -backend=false` in the isolated sandbox still downloads providers or remote registry modules unless `TF_PLUGIN_CACHE_DIR` is configured in the environment.

---

## Configuration

Settings can be provided via environment variables (`TF_GUARD_` prefix) or CLI flags:

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `TF_GUARD_WORKSPACE_ROOT` | Current working directory | Root directory constraining all path operations. |
| `TF_GUARD_TERRAFORM_BINARY` | `terraform` | Terraform executable name or absolute path. |
| `TF_GUARD_COMMAND_TIMEOUT_SECONDS` | `120.0` | Maximum execution time (seconds) per subprocess. |
| `TF_GUARD_MAX_OUTPUT_BYTES` | `10485760` (10 MiB) | Maximum captured bytes per subprocess stream. |
| `TF_GUARD_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL` (stderr only). |
| `TF_GUARD_TRANSPORT` | `stdio` | MCP transport (`stdio` or `sse`). |

---

## Development & Quality Gates

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy src
uv run pytest --cov=tf_guard_mcp --cov-report=term-missing --cov-fail-under=85
```

---

## License

Licensed under the [Apache License 2.0](LICENSE).
