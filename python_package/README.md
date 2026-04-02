# butterfence-cloud

> Lightweight Python client and local security engine for ButterFence Cloud.
> Scan code, IaC (Terraform/CloudFormation), and IAM policies for security issues.

[![PyPI](https://img.shields.io/badge/PyPI-butterfence--cloud-blue)](https://pypi.org/project/butterfence-cloud/)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

---

## Install

```bash
pip install butterfence-cloud                 # remote client only (lightweight)
pip install "butterfence-cloud[engine]"       # + local IaC/IAM engine (no server needed)
```

---

## Quick Start — Remote Client

```python
from butterfence_cloud import ButterfenceClient

client = ButterfenceClient(
    base_url="https://your-butterfence-server.com",
    api_key="your-api-key",
)

# Scan a local directory (auto-zipped and sent to server)
result = client.scan_directory("/path/to/repo")
for f in result.findings:
    print(f"[{f.severity}] {f.title} — {f.resource}")

# Scan a single file
result = client.scan_file("/path/to/main.tf")
print(f"Found {result.critical_count} CRITICAL issues")

# Async usage
async with ButterfenceClient(...) as client:
    result = await client.async_scan_directory("/path/to/repo")
```

---

## Quick Start — Local Engine (no server required)

```python
from butterfence_cloud import LocalEngine

engine = LocalEngine()

# Scan a full directory (IaC + optional IAM)
result = engine.scan_all("/path/to/repo", include_iam=False)
for f in result.findings:
    print(f"[{f.severity}] {f.title}")

# Scan just a single file
result = engine.scan_file("/path/to/main.tf")
print(result.summary)
```

---

## CLI

```bash
# Local scan (no server)
bf-cloud scan /path/to/repo

# Remote scan via server
bf-cloud scan --remote https://server.com --api-key KEY /path/to/repo

# JSON output (for CI pipelines)
bf-cloud scan --output json /path/to/repo

# IaC only, skip IAM
bf-cloud scan --iac-only /path/to/repo

# Limit findings returned
bf-cloud scan --max-findings 20 /path/to/repo
```

Exit code is `0` when no CRITICAL/HIGH findings, `1` otherwise — useful for CI gates.

---

## Pre-Commit Integration

Add to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/vedhcet-07/ButterFence-AWS
    rev: v0.1.0
    hooks:
      - id: butterfence-scan
```

---

## GitHub Actions Integration

```yaml
- name: ButterFence Security Scan
  uses: vedhcet-07/ButterFence-AWS/.github/actions/butterfence-action@v0.1.0
  with:
    api-key: ${{ secrets.BF_API_KEY }}
    base-url: https://your-butterfence-server.com
    fail-on: CRITICAL
```

---

## API Reference

### `ButterfenceClient`

HTTP client that calls the running ButterFence Cloud API.

| Method | Description |
|--------|-------------|
| `scan_directory(path, config?)` | Zip and scan a local directory via `POST /api/cli/scan` |
| `scan_file(path, config?)` | Zip and scan a single file |
| `scan_repo_path(repo_path, config?)` | Tell server to scan a server-side path |
| `async_scan_directory(path, config?)` | Async version of `scan_directory` |
| `async_scan_file(path, config?)` | Async version of `scan_file` |

### `LocalEngine`

Runs scans locally without a server. Requires `pip install "butterfence-cloud[engine]"`.

| Method | Description |
|--------|-------------|
| `scan_all(path, include_iam?, iam_region?)` | Full scan: IaC + code + optional IAM |
| `scan_file(path)` | Scan a single file |
| `scan_content(content, filename)` | Scan raw string content |

### `ScanResult`

Returned by all scan methods.

| Field | Type | Description |
|-------|------|-------------|
| `findings` | `list[Finding]` | All findings, sorted by severity |
| `total` | `int` | Total finding count |
| `critical_count` | `int` | CRITICAL severity count |
| `high_count` | `int` | HIGH severity count |
| `passed` | `bool` | `True` if no CRITICAL or HIGH findings |
| `summary` | `str` | Human-readable summary string |
| `elapsed_ms` | `int` | Scan duration in milliseconds |

### `Finding`

| Field | Type | Description |
|-------|------|-------------|
| `severity` | `str` | `CRITICAL \| HIGH \| MEDIUM \| LOW` |
| `title` | `str` | Short finding title |
| `resource` | `str` | Affected resource (file, IAM role, etc.) |
| `fix` | `str` | Recommended remediation |
| `file` | `str` | Source file path |
| `line` | `int` | Line number (0 if not applicable) |
| `detail` | `str` | Detailed description |

---

## Stable API Endpoints (Server)

These endpoints are stable and safe for the distribution layer to depend on:

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/cli/scan` | `POST` | Scan a repo path or base64-zip (no JWT required, uses API key) |
| `/api/iac/scan` | `POST` | Scan an uploaded IaC file (JWT required) |
| `/api/iam/review` | `GET` | Review IAM policies (JWT required) |
| `/api/cloud/findings` | `GET` | Get persisted findings for current user |
| `/api/graph/build` | `POST` | Build security dependency graph |
| `/api/graph/blast-radius` | `POST` | BFS blast radius from a vulnerable node |
| `/api/graph/simulate` | `POST` | Simulate attacker path from a node |

---

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `BF_BASE_URL` | ButterFence server URL | `http://localhost:8000` |
| `BF_API_KEY`  | API key for authentication | — |
| `BF_TIMEOUT`  | HTTP timeout in seconds | `30` |

---

## License

MIT — see [LICENSE](../LICENSE) for details.
