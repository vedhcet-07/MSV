<p align="center">
  <img src="https://raw.githubusercontent.com/ayush585/ButterFence/main/assets/logo.png" alt="ButterFence Logo" width="200">
</p>

<h1 align="center">ButterFence</h1>

<p align="center">
  <strong>AI-Native Cloud & Application Security Platform</strong> — Bridging developer workstation safety with deep AWS infrastructure posture management.
</p>

<p align="center">
  <a href="https://pypi.org/project/butterfence/"><img src="https://img.shields.io/pypi/v/butterfence.svg" alt="PyPI"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.10+-blue.svg" alt="Python 3.10+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License: MIT"></a>
</p>

---

## 🎯 Business Value: Why ButterFence?

Modern engineering teams face threats from both the code they generate (especially using AI assistants) and the cloud infrastructure they deploy. 

ButterFence solves this by providing a unified, context-aware platform:
- **For Developers & AppSec:** **ButterFence Pro** intercepts, red-teams, and auto-patches dangerous behaviors from AI coding agents locally before code is committed.
- **For CloudSec & DevSecOps:** **ButterFence Cloud** continuously audits AWS environments (Terraform, CloudFormation, IAM), discovering privilege escalation paths and misconfigurations, while visually mapping the "blast radius" of compromised assets over a security graph.

By integrating LLM-driven intelligence (powered primarily by AWS Bedrock's Claude 3.5 Sonnet) natively with RAG constraints (CIS Benchmarks), ButterFence sharply reduces false positives, offering actionable, context-rich security resolutions instead of generic alerts.

---

## ✨ Key Features

### ☁️ Cloud & Infrastructure Security
- **Deep IaC Scanning:** Analyzes Terraform and CloudFormation files against 21 critical/high rules (e.g., public S3 buckets, unencrypted RDS, wildcard IAM policies).
- **IAM Privilege Escalation Detection:** Scans live AWS IAM ecosystems for 8 complex escalation paths (like PassRole+Lambda or self-granting `AdministratorAccess`).
- **Security Dependency Graph:** Builds a holistic NetworkX-based mapping of your infrastructure to simulate attack paths and calculate the "blast radius" of vulnerable nodes.
- **Custom Org Policies:** Inject organization-specific rules (e.g., banned code patterns, mandatory resource tags) directly into the scanning pipeline.
- **RAG-Enhanced Insights:** Findings are contextualized strictly using official CIS AWS Benchmarks to ensure remediation advice is industry-standard compliant.

### 🛡️ Application & AI-Agent Safety
- **AI Agent Red-Teaming (ButterFence Pro):** 44+ attack scenarios running locally to catch toxic code, typsquatting, and supply-chain vulnerabilities injected by AI tools.
- **Code & Secret Scanning:** Detects Shannon entropy secrets, hardcoded credentials, and SAST-level vulnerabilities (SQLi, `eval()`, etc.) directly at the repository layer.
- **Multi-LLM Support:** Seamlessly switch between AWS Bedrock, Groq, Gemini, Grok, and Anthropic natively.

### 📊 Operations & Experience
- **SaaS-Ready Dashboard:** A modern, clean React+Vite web interface that organizes alerts, graphs, and settings intuitively.
- **Supabase Integration:** Full multi-tenant authentication, persistent Postgres data storage, and strict Row Level Security (RLS) built-in.

---

## 🚀 How to Run Locally

ButterFence consists of a powerful FastAPI Python backend and a React dashboard frontend.

### 1. Prerequisites
- **Python 3.10+**
- **Node.js 18+**
- A **Supabase** project (Sign up at supabase.com, set up a project to get keys).
- Active **AWS Credentials** configured locally (if analyzing live IAM).

### 2. Backend API Setup

```bash
# Clone the repository
git clone https://github.com/youruser/ButterFence-AWS
cd ButterFence-AWS

# Install the backend with cloud dependencies
pip install -e ".[api,cloud]"

# Prepare environment variables
cp .env.example .env
```

Edit your `.env` file to include your Supabase credentials, preferred LLM configuration, and AWS keys:
```ini
SUPABASE_URL=https://<your_project_id>.supabase.co
SUPABASE_ANON_KEY=<your_supabase_anon_key>
DB_BACKEND=sqlite          # Use sqlite for local dev, or supabase for prod
LLM_PROVIDER=bedrock       # Or groq, gemini, anthropic
```

Init your Database schema by running the script at `supabase/schema.sql` via Supabase SQL Editor.

```bash
# Start the Backend Server
uvicorn src.butterfence.api.server:app --host 0.0.0.0 --port 8000 --reload
```
*API documentation automatically hosted at: `http://localhost:8000/docs`*

### 3. Frontend Dashboard Setup

Open a new terminal window:
```bash
cd dashboard-react

# Install Node dependencies
npm install

# Connect the frontend to your backend and Supabase
echo "VITE_SUPABASE_URL=https://<your_project_id>.supabase.co" > .env.local
echo "VITE_SUPABASE_ANON_KEY=<your_supabase_anon_key>" >> .env.local
echo "VITE_API_URL=http://localhost:8000" >> .env.local

# Run the development server
npm run dev
```
*Dashboard runs instantly at: `http://localhost:5173`*

---

## 🛠️ Quick Testing Commands

No time to setup full AWS connections? You can test the endpoints quickly via `curl`.

**1. Mock IAM Scanning Request**
```bash
# Returns findings using realistic mock data (No AWS keys required)
curl "http://localhost:8000/api/iam/review?mock=true"
```

**2. Test an Infrastructure-as-Code File for vulnerabilities**
```bash
# Scans included dangerous terraform file
curl -X POST http://localhost:8000/api/iac/scan -F "file=@demo/vulnerable-demo.tf"
```

**3. Run the CLI Application Tooling**
```bash
butterfence init
butterfence audit
butterfence dashboard
```

---

## 📜 License & Architecture

- **License:** MIT
- **Tech Stack:** FastAPI (Backend), Vite + React 18 (Frontend), Supabase (Postgres & Auth), NetworkX (Graphs), LLMs (Bedrock, Groq, Anthropic, Gemini).

*Originally conceptualized at the Cerebral Valley Hackathon. ButterFence Pro extends local AI agent safety, and ButterFence Cloud secures the infrastructure.*
