<p align="center">
  <img src="https://raw.githubusercontent.com/ayush585/ButterFence/main/assets/logo.png" alt="ButterFence Logo" width="200">
</p>

<h1 align="center">ButterFence</h1>

<p align="center">
  <strong>AI-native cloud security platform</strong> — intercepts, red-teams, and auto-patches dangerous AI coding agent behavior, while providing deep AWS infrastructure scanning via IaC analysis, IAM privilege-escalation detection, and a security dependency graph.
</p>

<p align="center">
  <a href="https://pypi.org/project/butterfence/"><img src="https://img.shields.io/pypi/v/butterfence.svg" alt="PyPI"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.10+-blue.svg" alt="Python 3.10+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/tests-480%2B%20passing-brightgreen.svg" alt="Tests">
  <img src="https://img.shields.io/badge/CVSS-v3.1-orange.svg" alt="CVSS v3.1">
  <img src="https://img.shields.io/badge/AWS-Bedrock-FF9900.svg" alt="AWS Bedrock">
  <img src="https://img.shields.io/badge/Supabase-Auth%20%2B%20DB-3ECF8E.svg" alt="Supabase">
</p>

---

## Two Products, One Package

| | **ButterFence Pro** (CLI) | **ButterFence Cloud** (API + Dashboard) |
|---|---|---|
| **Target** | AI coding agent safety | AWS cloud infrastructure security |
| **Interface** | CLI + local web dashboard | React dashboard + FastAPI backend |
| **Auth** | API key file | Supabase JWT (email/password) |
| **LLM** | Claude / Gemini | Bedrock (primary) + Groq / Gemini / Grok / Anthropic |
| **Storage** | Local SQLite | SQLite (dev) → Supabase Postgres (prod) |
| **Status** | ✅ Shipped | ✅ All phases complete |

---

## ButterFence Cloud — Feature Overview

| # | Feature | Description |
|---|---------|-------------|
| 1 | **IaC Security Scanner** | Scans Terraform + CloudFormation for 21 misconfiguration rules: open SGs, public S3, unencrypted RDS, IAM wildcards, KMS rotation, Lambda auth, and more |
| 2 | **IAM Privilege Escalation Detector** | Detects 8 distinct escalation paths (PassRole+Lambda, AttachUserPolicy self-grant, CreateAccessKey, etc.) across all customer-managed policies |
| 3 | **Multi-LLM Engine** | Swap between AWS Bedrock (Claude 3.5 Sonnet), Groq, Gemini, Grok, or Anthropic via env var — no code changes |
| 4 | **Supabase Auth + Multi-Tenancy** | Signup/login via Supabase JWT. Every finding, policy, and graph is user-scoped with Row Level Security |
| 5 | **Security Graph** | NetworkX dependency graph with blast-radius analysis and attack path simulation |
| 6 | **RAG Context Injection** | CIS AWS Benchmarks + AWS security best practices injected as ground truth into every LLM prompt |
| 7 | **Org Policy Customization** | Upload a YAML/JSON policy with custom rules, banned patterns, severity overrides, approved libraries — injected into every scan |
| 8 | **Persistent Findings DB** | All scan results written to SQLite (dev) or Supabase Postgres (prod). Query via `GET /api/cloud/findings` |
| 9 | **Code Scanner** | Shannon entropy secret detection + SAST patterns (SQL injection, `eval()`, `shell=True`, hardcoded creds) |
| 10 | **React Dashboard** | Vite + React 18 + TypeScript dashboard with IaC, IAM, Graph, Settings, and Report pages |

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────────────┐
│              React Dashboard  (Vite + React 18 + TypeScript)                 │
│   /login  /signup  │  /dashboard  /iac  /iam  /graph  /report  /settings    │
└────────────────────────┬─────────────────────────────────────────────────────┘
                         │ Authorization: Bearer <supabase_jwt>
┌────────────────────────▼─────────────────────────────────────────────────────┐
│                          FastAPI Backend                                      │
│  get_current_user() validates Supabase JWT on every protected route           │
│  POST /api/iac/scan          GET  /api/iam/review                             │
│  GET  /api/cloud/findings    POST /api/scan/all                               │
│  POST /api/org/config        POST /api/settings/llm-provider                 │
│  POST /api/graph/build       GET  /api/graph/data                             │
│  POST /api/graph/blast-radius      POST /api/graph/simulate                  │
└───┬─────────────────────────────────────────────┬────────────────────────────┘
    │                                             │
┌───▼──────────────┐  ┌────────────────┐  ┌──────▼──────────────────┐
│  iac_scanner.py  │  │ iam_reviewer   │  │  graph/ (networkx)       │
│  15 TF + 6 CF    │  │ boto3 IAM API  │  │  builder / blast_radius  │
│  + secret regex  │  │ + mock mode    │  │  simulator / store       │
└───┬──────────────┘  └──────┬─────────┘  └──────────────────────────┘
    └──────────────┬──────────┘
                  │  ask_llm() + CIS benchmark context + org-policy context
    ┌─────────────▼─────────────────────────────┐
    │           src/butterfence/llm/             │
    │  bedrock.py (PRIMARY — Claude 3.5 Sonnet)  │
    │  groq / gemini / grok / anthropic          │
    │  factory.py — switch via LLM_PROVIDER env  │
    └─────────────┬─────────────────────────────┘
                  │
    ┌─────────────▼─────────────────────────────┐
    │         Supabase Postgres                  │
    │  profiles  cloud_findings  graph_data      │
    │  org_policies  (all with RLS)              │
    └───────────────────────────────────────────┘
```

---

## Cloud API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/iac/scan` | Upload a `.tf`, `.yaml`, or `.json` IaC file — returns findings |
| `GET` | `/api/iam/review` | Scan live AWS IAM or use `?mock=true` for demo |
| `GET` | `/api/cloud/findings` | Retrieve persisted scan findings for authenticated user |
| `POST` | `/api/scan/all` | Run IaC + IAM + code scan together |
| `POST` | `/api/org/config` | Upload org-specific security policy (YAML/JSON) |
| `POST` | `/api/settings/llm-provider` | Switch LLM provider at runtime |
| `POST` | `/api/graph/build` | Build security dependency graph from a directory |
| `GET` | `/api/graph/data` | Retrieve stored graph for the authenticated user |
| `POST` | `/api/graph/blast-radius` | Given a node ID, compute impact radius |
| `POST` | `/api/graph/simulate` | Generate attack path narrative via LLM |

Swagger UI at **`http://localhost:8000/docs`**.

---

## IaC Scanner Rules

### Terraform (15 rules)
| Severity | Rule |
|----------|------|
| CRITICAL | S3 public ACL (`acl = "public-read"`) |
| CRITICAL | `block_public_acls`, `block_public_policy`, `restrict_public_buckets` = false |
| CRITICAL | Security group allows SSH from `0.0.0.0/0` (port 22) |
| CRITICAL | Security group allows RDP from `0.0.0.0/0` (port 3389) |
| CRITICAL | IAM policy wildcard `Action = "*"` |
| CRITICAL | RDS `publicly_accessible = true` |
| HIGH | IAM policy wildcard `Resource = "*"` |
| HIGH | RDS `storage_encrypted = false` |
| HIGH | CloudTrail `enable_log_file_validation = false` |
| HIGH | Lambda URL `authorization_type = "NONE"` |
| HIGH | RDS `skip_final_snapshot = true` |
| MEDIUM | KMS `enable_key_rotation = false` |
| MEDIUM | CloudTrail `is_multi_region_trail = false` |
| MEDIUM | RDS `deletion_protection = false` |
| MEDIUM | RDS `backup_retention_period = 0` |

### CloudFormation (6 rules)
| Severity | Rule |
|----------|------|
| CRITICAL | `BlockPublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets` = false |
| CRITICAL | `PubliclyAccessible: true` on RDS |
| CRITICAL | IAM `Action: "*"` wildcard |
| HIGH | `StorageEncrypted: false` on RDS |
| HIGH | Lambda `AuthorizationType: NONE` |
| MEDIUM | `DeletionPolicy: Delete` on stateful resources |

### Regex Fallback (any format)
- Hardcoded AWS access key (`AKIA...`)
- Hardcoded passwords, secrets, tokens

---

## IAM Reviewer — Privilege Escalation Detection

8 proven escalation paths, all mapped to CRITICAL (CVSS 9.5):

| Path | Mechanism |
|------|-----------|
| `CreatePolicyVersion + SetDefaultPolicyVersion` | Inject a new admin policy version |
| `PassRole + Lambda:CreateFunction + InvokeFunction` | Deploy Lambda as admin role, invoke it |
| `PassRole + EC2:RunInstances` | Launch EC2 with admin role attached |
| `AttachUserPolicy` | Self-grant `AdministratorAccess` |
| `PutUserPolicy` | Inject inline admin policy on any user |
| `AddUserToGroup` | Join admin group directly |
| `UpdateAssumeRolePolicy` | Hijack trust policy of any role |
| `CreateAccessKey` | Mint access keys for any user (lateral movement) |

Plus: root account access keys, root MFA disabled, `Principal:*` trust policies, MFA missing on console users (CIS 1.5), access key age >90 days (CIS 1.14).

---

## Quickstart — ButterFence Cloud

### 1. Prerequisites

```bash
# Clone
git clone https://github.com/youruser/ButterFence-AWS
cd ButterFence-AWS

# Install backend (Python 3.10+)
pip install -e ".[api,cloud]"

# Install frontend
cd dashboard-react && npm install && cd ..
```

### 2. Environment Variables

Copy `.env.example` to `.env` and fill in:

```ini
# ── Supabase ─────────────────────────────────────────────────
SUPABASE_URL=https://<project>.supabase.co
SUPABASE_ANON_KEY=eyJhbGci...
SUPABASE_SERVICE_ROLE_KEY=eyJhbGci...    # backend uses this to verify JWTs
SUPABASE_DB_URL=postgresql://postgres:pw@db.<project>.supabase.co:5432/postgres

# ── LLM ──────────────────────────────────────────────────────
LLM_PROVIDER=bedrock                     # bedrock | groq | gemini | grok | anthropic
BEDROCK_MODEL_ID=us.anthropic.claude-3-5-sonnet-20241022-v2:0   # or override with any model

# ── AWS (for Bedrock + real IAM scan) ────────────────────────
AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=...
AWS_DEFAULT_REGION=us-east-1

# ── Dev toggles ───────────────────────────────────────────────
DB_BACKEND=sqlite                        # sqlite (local) | supabase (prod)
DEV_BYPASS_AUTH=1                        # skip JWT validation for local curl tests
IAM_MOCK=1                               # 1 = return hardcoded demo findings
SUPABASE_JWT_SECRET=your-jwt-secret      # Supabase → Settings → API → JWT secret
```

### 3. Set up Supabase Schema

In the Supabase SQL Editor, run:

```bash
# All tables + RLS in one file:
cat supabase/schema.sql
```

This creates: `profiles`, `cloud_findings`, `graph_nodes`, `graph_edges`, `org_policies`.

### 4. Start the Backend

```bash
uvicorn src.butterfence.api.server:app --host 0.0.0.0 --port 8000 --reload
```

Visit `http://localhost:8000/docs` to see the Swagger UI.

### 5. Start the Frontend

```bash
cd dashboard-react

# Create .env.local
echo "VITE_SUPABASE_URL=https://<project>.supabase.co" > .env.local
echo "VITE_SUPABASE_ANON_KEY=eyJhbGci..." >> .env.local
echo "VITE_API_URL=http://localhost:8000" >> .env.local

npm run dev
```

Open `http://localhost:5173`.

---

## Local Test Sequence (AWS Services, Local Compute)

```bash
# 1. Verify AWS credentials
aws sts get-caller-identity

# 2. Test Bedrock LLM
python -c "
from butterfence.llm import ask_llm
print(ask_llm('List 3 AWS security best practices.'))
"

# 3. Health check
curl http://localhost:8000/health

# 4. IAM Review (mock first, then real)
curl "http://localhost:8000/api/iam/review?mock=true"
# Then set IAM_MOCK=0 and restart for live scan

# 5. IaC scan with the demo vulnerable file
curl -X POST http://localhost:8000/api/iac/scan \
  -F "file=@demo/vulnerable-demo.tf"

# 6. CloudFormation scan
curl -X POST http://localhost:8000/api/iac/scan \
  -F "file=@demo/bad-cf-template.yaml"
```

### Quick Fix Table

| Error | Cause | Fix |
|-------|-------|-----|
| `NoCredentialsError` | `.env` not loaded | Ensure `python-dotenv` loads at startup |
| `AccessDeniedException` on Bedrock | Model access not granted | Enable Claude in Bedrock console → Model Access |
| `AccessDeniedException` on IAM | Missing `IAMReadOnlyAccess` | Attach `IAMReadOnlyAccess` to your IAM user |
| Supabase `401 Unauthorized` | Wrong anon key | Copy `anon public` from Supabase → Settings → API |
| Frontend blank page | Wrong `VITE_API_URL` | Set to `http://localhost:8000` (no trailing slash) |

---

## Org Policy Customization

Upload a YAML policy file to customize every scan for your organization:

```yaml
# demo/org-policy.yaml
org_name: Acme Corp
language: python
banned_patterns:
  - "eval\\("
  - "shell=True"
  - "0\\.0\\.0\\.0/0"
approved_libraries:
  - boto3
  - requests
custom_rules:
  - name: no-hardcoded-region
    pattern: "us-east-1"
    severity: LOW
    files: "**/*.py"
severity_overrides:
  "S3 bucket not encrypted": CRITICAL
coding_style_notes: |
  All functions must have type hints. No f-string SQL queries.
```

```bash
curl -X POST http://localhost:8000/api/org/config \
  -H "Content-Type: application/json" \
  -d @demo/org-policy.json
```

The policy is stored per-user in `org_policies` (SQLite or Supabase) and injected into every subsequent LLM call.

---

## Multi-LLM Configuration

Switch providers at any time — no code changes:

```ini
# In .env — pick one:
LLM_PROVIDER=bedrock       # AWS Bedrock (Claude 3.5 Sonnet) — Primary
LLM_PROVIDER=groq          # Groq (llama-3-70b-8192) — fast + free tier
LLM_PROVIDER=gemini        # Google Gemini 1.5 Pro
LLM_PROVIDER=anthropic     # Anthropic direct (not Bedrock)
LLM_PROVIDER=grok          # xAI Grok (OpenAI-compatible)

# Override Bedrock model (any model you have access to):
BEDROCK_MODEL_ID=us.anthropic.claude-3-5-sonnet-20241022-v2:0
```

Or switch live via the API (also updates the header badge in the dashboard):

```bash
curl -X POST http://localhost:8000/api/settings/llm-provider \
  -H "Content-Type: application/json" \
  -d '{"provider": "groq"}'
```

---

## Production Deployment (AWS + Vercel)

### Backend → AWS EC2 / ECS / Elastic Beanstalk

```bash
# EC2 example
git clone <repo> && cd ButterFence-AWS
pip install -e ".[api,cloud]"

# Copy your production .env (use Secrets Manager or Parameter Store)
# Start with gunicorn for production:
gunicorn src.butterfence.api.server:app \
  -w 4 -k uvicorn.workers.UvicornWorker \
  --bind 0.0.0.0:8000
```

Or with **Docker**:
```bash
docker build -t butterfence-api .
docker run -p 8000:8000 --env-file .env butterfence-api
```

### Frontend → Vercel / Netlify / S3+CloudFront

```bash
cd dashboard-react
npm run build          # Produces dist/

# Vercel: just connect repo, set Root Directory = dashboard-react
# Add env vars: VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY, VITE_API_URL=<your-ec2-url>
```

---

## Project Structure

```
ButterFence-AWS/
├── src/butterfence/
│   ├── api/
│   │   ├── server.py               # FastAPI app factory + CORS
│   │   ├── cloud_routes.py         # All /api/* endpoints (auth-guarded)
│   │   ├── auth.py                 # Supabase JWT verification middleware
│   │   └── schemas.py              # Pydantic request/response models
│   ├── llm/
│   │   ├── __init__.py             # ask_llm() + RAG context + org-policy injection
│   │   ├── base.py                 # BaseLLMProvider abstract class
│   │   ├── bedrock.py              # AWS Bedrock (primary)
│   │   ├── groq_provider.py        # Groq
│   │   ├── gemini.py               # Google Gemini
│   │   ├── grok.py                 # xAI Grok
│   │   ├── anthropic_provider.py   # Anthropic direct
│   │   └── factory.py              # LLM_PROVIDER → provider instance
│   ├── org/
│   │   ├── schema.py               # OrgPolicy + CustomRule Pydantic models
│   │   ├── config.py               # parse YAML/JSON, SQLite/Supabase CRUD
│   │   └── __init__.py             # Public exports
│   ├── context/
│   │   ├── cis_aws_benchmarks.md   # CIS AWS Benchmark reference (RAG)
│   │   └── aws_security_best_practices.md  # AWS security best practices (RAG)
│   ├── iac_scanner.py              # Terraform + CloudFormation scanner (21 rules)
│   ├── iam_reviewer.py             # IAM audit (boto3) + 8 privesc paths + mock
│   ├── cloud_db.py                 # CloudFinding CRUD (SQLite ↔ Supabase)
│   ├── cloud_types.py              # CloudFinding dataclass + sort_findings()
│   ├── graph/                      # Security graph (networkx) — Phase 9/10
│   │   ├── builder.py
│   │   ├── blast_radius.py
│   │   ├── simulator.py
│   │   └── store.py
│   ├── database.py                 # Original SQLite layer (threats/rules/audit)
│   ├── scanner.py                  # Code secret + SAST scanner
│   └── ...                         # ButterFence Pro CLI modules
├── dashboard-react/                # Vite + React 18 + TypeScript frontend
│   ├── src/pages/
│   │   ├── LoginPage.tsx
│   │   ├── DashboardPage.tsx
│   │   ├── IaCPage.tsx
│   │   ├── IAMPage.tsx
│   │   ├── GraphPage.tsx
│   │   ├── ReportPage.tsx
│   │   └── SettingsPage.tsx
│   └── src/lib/supabaseClient.ts   # Supabase JS client
├── supabase/
│   └── schema.sql                  # All tables + RLS policies
├── demo/
│   ├── vulnerable-demo.tf          # Triggers all 15 Terraform findings
│   ├── bad-cf-template.yaml        # Triggers all 6 CF findings
│   ├── org-policy.yaml             # Acme Corp sample org policy
│   └── leaky-app.py                # Triggers code scanner findings
└── .env.example                    # All env var docs
```

---

## ButterFence Pro — CLI (Original)

The original AI coding agent safety tool remains fully intact.

```bash
pip install butterfence

butterfence init           # initialize in your project
butterfence audit          # 44-scenario red team (CVSS v3.1 scores)
butterfence redteam --model gemini --fix   # AI attacks → AI patches
butterfence supply-chain   # typosquatting + malicious package detection
butterfence dashboard      # local 6-page dark web UI
butterfence ci --min-score 80   # CI/CD gate with exit codes
```

**Key capabilities:**
- 44 red-team scenarios across 11 threat categories
- Multi-model adversarial testing (Claude + Gemini simultaneously)
- Shannon entropy secret detection
- CVSS v3.1 scoring with attack vector breakdown
- AMD Ryzen AI NPU edge mode (ONNX, zero cloud)
- SARIF 2.1.0 output for GitHub Code Scanning
- SHA-256 tamper-evident audit log

---

## Dependencies

```bash
# Backend (all cloud features)
pip install -e ".[api,cloud]"

# Frontend
cd dashboard-react && npm install
```

| Group | Key Packages |
|-------|-------------|
| `api` | `fastapi>=0.109`, `uvicorn>=0.27`, `pydantic>=2`, `python-jose` |
| `cloud` | `boto3>=1.34`, `supabase>=2.0`, `pyyaml>=6`, `networkx>=3.2` |
| `llm` | `groq>=0.9`, `google-generativeai>=0.5`, `anthropic>=0.39`, `openai>=1.0` |
| `dev` | `pytest>=8`, `httpx>=0.27` |

---

## License

MIT

---

## Built With / Acknowledgments

- **AWS Bedrock** — Claude 3.5 Sonnet as the primary LLM engine
- **Supabase** — Auth + Postgres + Row Level Security
- **FastAPI + Uvicorn** — async Python backend
- **React 18 + Vite + TypeScript** — frontend dashboard
- **NetworkX** — security dependency graph
- **CIS AWS Foundations Benchmark** — rule reference for IaC + IAM detections

Original ButterFence Pro created during the **Cerebral Valley hackathon (Feb 2026)**. ButterFence Cloud backend (Phases 0–10) built to extend it into a full AWS cloud security platform.
