![TF Guard MCP — Read-only Terraform drift, policy, and patch validation](docs/assets/cover.png)

# TF Guard MCP

A read-only **Model Context Protocol (MCP)** server in Python (`v0.1.0`, Beta) that gives AI coding agents (Antigravity, Claude Code, Cursor, Gemini CLI) deterministic Terraform drift inspection, static least-privilege security auditing, and isolated temporary-directory patch validation.

[Project Metadata](pyproject.toml) · [CI Workflow](.github/workflows/ci.yml) · [Test Suite](tests) · [Apache-2.0 License](LICENSE)

---

## Overview & Design Principles

AI agents should inspect infrastructure changes deterministically rather than guessing HCL diffs or mutating live cloud state. `tf-guard-mcp` wraps Terraform JSON outputs and static policy checks behind frozen **Pydantic v2** schemas with explicit process and filesystem guardrails:

- **Read-Only Subprocess Policy:** Only `init`, `validate`, `plan`, `show`, and `version` subcommands are allowlisted. Mutating subcommands (`apply`, `destroy`, `import`, `taint`, `untaint`, `state`, `force-unlock`, `workspace`, `login`, `logout`, `console`, `fmt`, `get`) and mutating/migration flags (`-destroy`, `-auto-approve`, `-lock=true`, `-migrate-state`, `-force-copy`, `-reconfigure`, `-upgrade`) are rejected before subprocess spawn. Live `plan` invocations enforce `-lock=false -input=false`.
- **Sensitive Value Redaction:** Recursively masks values flagged in Terraform's `before_sensitive`, `after_sensitive`, and `sensitive_values` trees, as well as string attributes matching secret key patterns (`password`, `secret`, `token`, `private_key`, `access_key`, `api_key`, `client_secret`, `connection_string`), as `"[REDACTED_SENSITIVE]"` prior to returning responses.
- **Workspace Containment:** Resolves every `working_dir` and file argument via `Path.resolve()` and enforces containment inside `TF_GUARD_WORKSPACE_ROOT`, rejecting `..` escapes, symlinks outside root, and multi-segment `-out` paths.
- **Isolated Patch Sandbox:** `validate_patch` copies `.tf`, `.tf.json`, `.tfvars`, `.tfvars.json`, and `.hcl` files (excluding `.terraform/` and symlinks) into a fresh `tempfile.TemporaryDirectory()`, applies unified diffs strictly to relative non-symlink `.tf`/`.tf.json` targets, and runs `terraform init -backend=false -input=false` + `terraform validate -json` without modifying the user's working tree.
- **Protocol Purity & Environment Sanitization:** Strips `TF_CLI_ARGS*` overrides from child environments, enforces output byte caps (`10 MiB` default) and command timeouts, and routes all `structlog` JSON telemetry exclusively to `sys.stderr` so `sys.stdout` remains clean for JSON-RPC framing.

---

## Security Boundaries & Operational Caveats

- **`-lock=false` is not a full execution sandbox:** Passing `-lock=false` prevents Terraform from acquiring or holding remote state locks, and subcommand allowlisting prevents `apply`/`destroy`. However, executing a live `terraform plan` still invokes configured Terraform providers, refreshes data sources, and may make network calls or execute local commands if a configuration uses providers/data sources such as `external` or custom plugins.
- **Untrusted HCL:** Only run live `plan` or `validate_patch` operations against trusted Terraform configurations using least-privilege, read-only cloud credentials inside an isolated environment. When inspecting untrusted plans, pre-generate `terraform show -json` in an isolated CI runner and pass `plan_json_path` for offline analysis (which does not invoke the Terraform binary).
- **Offline / Air-Gapped Sandboxes:** `terraform init -backend=false` inside `validate_patch` skips state backend initialization, but still downloads provider binaries or registry modules unless `TF_PLUGIN_CACHE_DIR` (or a local filesystem mirror) is configured.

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

    Agent <-->|"JSON-RPC"| MCP
    MCP --> Tools
    Tools --> Runner
    Tools --> Parser
    Tools --> Auditor
    Tools --> Sandbox
    Sandbox --> Runner
    Runner -->|"Allowlist + Timeout"| TF
```

---

## Installation & MCP Client Configuration

Requires **Python 3.12+** and [`uv`](https://docs.astral.sh/uv/). The Terraform CLI is required for live `plan` and `validate_patch` runs (offline `plan_json_path` inspection runs without Terraform installed).

### Using `uvx` (`mcp.json`)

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

### Local Development Checkout

```bash
git clone https://github.com/NicolaM99/tf-guard-mcp.git
cd tf-guard-mcp
uv sync --python 3.12
uv run tf-guard-mcp --workspace-root /path/to/your/terraform/repo
```

---

## MCP Tools Reference

All tools register MCP annotations `read_only_hint=True`, `destructive_hint=False`, `idempotent_hint=True`, and `open_world_hint=True` (live `plan` and `validate_patch` runs may interact with external cloud APIs or the Terraform Registry; offline `plan_json_path` runs do not invoke Terraform).

### 1. `scan_drift`

Deterministically inspects Terraform planned changes and infrastructure drift (`create`, `update`, `delete`, `replace`) with sensitive attributes redacted.

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `working_dir` | `str` | *required* | Workspace-relative or contained absolute directory path. |
| `plan_json_path` | `str \| null` | `null` | Optional path to a pre-generated `terraform show -json` artifact (offline mode). |
| `include_no_op` | `bool` | `false` | Include unchanged (`no-op` / `read`) resources in the returned report. |

**Returns:** `DriftReport` (`summary`, `resources[]` sorted by action severity, `terraform_version`, `error`).

### 2. `audit_security`

Evaluates planned Terraform resources against deterministic least-privilege, network, storage, encryption, and resilience rules. `summary.passed` evaluates to `true` iff both `critical` and `high` finding counts are zero.

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `working_dir` | `str` | *required* | Workspace-relative or contained absolute directory path. |
| `plan_json_path` | `str \| null` | `null` | Optional path to a pre-generated `terraform show -json` artifact. |
| `min_severity` | `"low" \| "medium" \| "high" \| "critical"` | `"low"` | Minimum severity threshold for returned findings. |

**Returns:** `AuditReport` (`summary.passed`, counts by severity, `findings[]`, `rules_evaluated[]`, `error`).

#### Built-In Policy Catalog

| Rule ID | Category | Severity | Policy Check |
| :--- | :--- | :--- | :--- |
| `TFG-IAM-001` | IAM | `CRITICAL` | Wildcard IAM action (`*` or `service:*`) with `Effect = Allow` |
| `TFG-IAM-002` | IAM | `HIGH` | Wildcard IAM resource (`*`) with `Effect = Allow` |
| `TFG-IAM-003` | IAM | `CRITICAL` | Unconditioned `Principal: "*"` on AWS policies or GCP `allUsers` / `allAuthenticatedUsers` bindings |
| `TFG-NET-001` | Network | `CRITICAL` | Public ingress (`0.0.0.0/0`, `::/0`, `*`, `Internet`) on admin/DB ports (`22`, `3389`, `5432`, `3306`, `6379`, `27017`, `1433`) or all ports across AWS/GCP/Azure |
| `TFG-NET-002` | Network | `MEDIUM` | Public internet ingress (`0.0.0.0/0`, `::/0`, `*`) on non-admin ports across AWS/GCP/Azure |
| `TFG-STG-001` | Storage | `HIGH` | Public S3 ACLs, disabled S3 Public Access Block flags, or Azure public blob access |
| `TFG-ENC-001` | Encryption | `HIGH` | Unencrypted S3 buckets, EBS volumes, or RDS instances/clusters |
| `TFG-RES-001` | Resilience | `MEDIUM` | Missing `deletion_protection = true` on AWS RDS or GCP Cloud SQL instances |

### 3. `validate_patch`

Applies a proposed unified diff to `.tf` / `.tf.json` files inside an isolated temporary directory, runs `terraform init -backend=false -input=false` and `terraform validate -json`, and optionally executes `terraform plan -lock=false -input=false`.

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `working_dir` | `str` | *required* | Target Terraform module directory inside `workspace_root`. |
| `unified_diff` | `str` | *required* | Standard unified diff targeting relative `.tf` or `.tf.json` files (file deletions rejected). |
| `run_plan` | `bool` | `false` | Execute `terraform plan -lock=false -input=false` after validation succeeds. |
| `state_fixture_path` | `str \| null` | `null` | Optional contained `.tfstate` fixture copied into the sandbox for planning. |

**Returns:** `ValidationResult` (`valid`, `init_succeeded`, `validate_succeeded`, `plan_succeeded`, `applied_files`, `diagnostics[]`, `drift_report`, `error`).

---

## Configuration

Settings can be configured via `TF_GUARD_` environment variables or CLI flags (`--workspace-root`, `--transport`, `--log-level`, `--version`):

| Environment Variable | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `TF_GUARD_WORKSPACE_ROOT` | `--workspace-root` | Current working directory | Root directory constraining all workspace and fixture paths. |
| `TF_GUARD_TRANSPORT` | `--transport` | `stdio` | MCP transport protocol (`stdio` or `sse`). |
| `TF_GUARD_LOG_LEVEL` | `--log-level` | `INFO` | Log verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`) on `stderr`. |
| `TF_GUARD_TERRAFORM_BINARY` | — | `terraform` | Terraform executable name or absolute binary path. |
| `TF_GUARD_COMMAND_TIMEOUT_SECONDS` | — | `120.0` | Per-subprocess execution timeout in seconds (`1.0`–`600.0`). |
| `TF_GUARD_MAX_OUTPUT_BYTES` | — | `10485760` (10 MiB) | Maximum captured bytes per subprocess stream (`1 KiB`–`100 MiB`). |

---

## Development & Quality Gates

The repository includes unit, adversarial, and MCP server integration tests under [`tests/`](tests), enforced in GitHub Actions across Python `3.12`, `3.13`, and `3.14` ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy src
uv run pytest --cov=tf_guard_mcp --cov-report=term-missing --cov-fail-under=85
```

Verified local baseline: `ruff format`, `ruff check`, and strict `mypy` pass with zero errors; `pytest` passes `88` tests (`1` OS-symlink test skipped on unprivileged Windows) at **`87.25%` branch coverage**.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
