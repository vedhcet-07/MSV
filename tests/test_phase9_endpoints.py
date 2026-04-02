"""
Phase 9 — API Extensions: integration tests.

Tests all 7 Phase 9 items:
  POST  /api/iac/scan
  GET   /api/iam/review
  GET   /api/cloud/findings
  POST  /api/scan/all
  POST  /api/settings/llm-provider
  POST  /api/org/config
  New Pydantic schemas in schemas.py
"""

from __future__ import annotations

import os
import sys

import pytest

# Make sure the src/ tree is importable when running pytest from project root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

# Dev-bypass: no real Supabase required — API key acts as JWT in local mode
os.environ.setdefault("BUTTERFENCE_API_KEY", "bf-dev-key-change-me")
AUTH_HEADERS = {"Authorization": "Bearer bf-dev-key-change-me"}

# ─── Fixture ──────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def client():
    from butterfence.api import create_app
    from fastapi.testclient import TestClient
    app = create_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


# ─── 1. Pydantic schema smoke tests ──────────────────────────────────────────

class TestSchemas:
    def test_cloud_finding_schema(self):
        from butterfence.api.schemas import CloudFindingSchema
        s = CloudFindingSchema(type="iac", severity="HIGH", resource="aws_s3_bucket.demo", title="Public S3")
        assert s.type == "iac"
        assert s.severity == "HIGH"

    def test_iac_scan_response_schema(self):
        from butterfence.api.schemas import IacScanResponse
        r = IacScanResponse(filename="demo.tf", total=0)
        assert r.total == 0

    def test_iam_review_response_schema(self):
        from butterfence.api.schemas import IamReviewResponse
        r = IamReviewResponse(total=0, mock_mode=True)
        assert r.mock_mode is True

    def test_scan_all_response_schema(self):
        from butterfence.api.schemas import ScanAllResponse
        r = ScanAllResponse(total=0)
        assert r.code == []
        assert r.iac == []
        assert r.iam == []

    def test_cloud_findings_response_schema(self):
        from butterfence.api.schemas import CloudFindingsResponse
        r = CloudFindingsResponse(total=5, page=1)
        assert r.total == 5

    def test_llm_provider_request_valid(self):
        from butterfence.api.schemas import LLMProviderRequest
        r = LLMProviderRequest(provider="groq")
        assert r.provider == "groq"

    def test_llm_provider_request_invalid(self):
        from pydantic import ValidationError
        from butterfence.api.schemas import LLMProviderRequest
        with pytest.raises(ValidationError):
            LLMProviderRequest(provider="openai")  # not in allowed list

    def test_org_policy_request_schema(self):
        from butterfence.api.schemas import OrgPolicyRequest, CustomRuleItem
        rule = CustomRuleItem(name="no-eval", pattern="eval(", severity="HIGH")
        req = OrgPolicyRequest(org_name="Acme", banned_patterns=["eval("], custom_rules=[rule])
        assert req.org_name == "Acme"
        assert len(req.custom_rules) == 1

    def test_org_policy_response_schema(self):
        from butterfence.api.schemas import OrgPolicyResponse
        r = OrgPolicyResponse(status="ok", org_name="Acme", rules_loaded=3, banned_patterns_loaded=2)
        assert r.status == "ok"

    def test_graph_schemas(self):
        from butterfence.api.schemas import GraphNodeSchema, GraphEdgeSchema, GraphDataResponse
        node = GraphNodeSchema(id="n1", label="main.tf", type="file", color="red")
        edge = GraphEdgeSchema(source="n1", target="n2", label="imports")
        resp = GraphDataResponse(nodes=[node], edges=[edge])
        assert len(resp.nodes) == 1
        assert len(resp.edges) == 1

    def test_blast_radius_schema(self):
        from butterfence.api.schemas import BlastRadiusResponse
        r = BlastRadiusResponse(node_id="n1", red=["n1"], orange=["n2"], total_affected=2)
        assert r.total_affected == 2

    def test_attack_sim_schema(self):
        from butterfence.api.schemas import AttackSimResponse
        r = AttackSimResponse(start_node="n1", path=["n1", "n2"], narrative="Attacker moved laterally")
        assert "Attacker" in r.narrative

    def test_cli_scan_schemas(self):
        from butterfence.api.schemas import CliScanRequest, CliFindingSchema, CliScanResponse
        req = CliScanRequest(repo_path="/tmp/repo")
        finding = CliFindingSchema(severity="CRITICAL", title="SSH open", resource="sg-123")
        resp = CliScanResponse(findings=[finding], total=1, critical_count=1)
        assert resp.critical_count == 1


# ─── 2. POST /api/iac/scan ────────────────────────────────────────────────────

class TestIacScan:
    TF_CONTENT = (
        'resource "aws_s3_bucket" "demo" { bucket = "test" }\n'
        'resource "aws_security_group" "sg" {\n'
        '  ingress { from_port = 22 to_port = 22 protocol = "tcp" cidr_blocks = ["0.0.0.0/0"] }\n'
        '}'
    ).encode()

    def test_iac_scan_returns_200(self, client):
        r = client.post(
            "/api/iac/scan",
            files={"file": ("demo.tf", self.TF_CONTENT, "text/plain")},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200

    def test_iac_scan_response_shape(self, client):
        r = client.post(
            "/api/iac/scan",
            files={"file": ("demo.tf", self.TF_CONTENT, "text/plain")},
            headers=AUTH_HEADERS,
        )
        body = r.json()
        assert "filename" in body
        assert "findings" in body
        assert "total" in body
        assert "elapsed_ms" in body
        assert isinstance(body["findings"], list)

    def test_iac_scan_detects_ssh_open(self, client):
        r = client.post(
            "/api/iac/scan",
            files={"file": ("demo.tf", self.TF_CONTENT, "text/plain")},
            headers=AUTH_HEADERS,
        )
        body = r.json()
        # IaC scanner should detect open SSH (port 22 0.0.0.0/0)
        severities = [f["severity"] for f in body["findings"]]
        assert any(s in ("CRITICAL", "HIGH") for s in severities), (
            f"Expected at least one HIGH/CRITICAL finding, got: {severities}"
        )

    def test_iac_scan_requires_auth(self, client):
        r = client.post(
            "/api/iac/scan",
            files={"file": ("demo.tf", self.TF_CONTENT, "text/plain")},
        )
        assert r.status_code in (401, 403)

    def test_iac_scan_cloudformation(self, client):
        cf_content = (
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  MyBucket:\n"
            "    Type: AWS::S3::Bucket\n"
        ).encode()
        r = client.post(
            "/api/iac/scan",
            files={"file": ("template.yaml", cf_content, "text/plain")},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200
        assert r.json()["filename"] == "template.yaml"


# ─── 3. GET /api/iam/review ───────────────────────────────────────────────────

class TestIamReview:
    def test_iam_review_mock_returns_200(self, client):
        r = client.get("/api/iam/review?mock=true", headers=AUTH_HEADERS)
        assert r.status_code == 200

    def test_iam_review_mock_shape(self, client):
        r = client.get("/api/iam/review?mock=true", headers=AUTH_HEADERS)
        body = r.json()
        assert "findings" in body
        assert "total" in body
        assert "mock_mode" in body
        assert "elapsed_ms" in body
        assert body["mock_mode"] is True

    def test_iam_review_mock_has_findings(self, client):
        r = client.get("/api/iam/review?mock=true", headers=AUTH_HEADERS)
        body = r.json()
        assert body["total"] > 0, "Mock mode should return at least 1 finding"
        assert len(body["findings"]) == body["total"]

    def test_iam_review_finding_fields(self, client):
        r = client.get("/api/iam/review?mock=true", headers=AUTH_HEADERS)
        findings = r.json()["findings"]
        if findings:
            f = findings[0]
            assert "type" in f
            assert "severity" in f
            assert "title" in f
            assert f["type"] == "iam"

    def test_iam_review_requires_auth(self, client):
        r = client.get("/api/iam/review?mock=true")
        assert r.status_code in (401, 403)


# ─── 4. GET /api/cloud/findings ──────────────────────────────────────────────

class TestCloudFindings:
    def test_cloud_findings_returns_200(self, client):
        r = client.get("/api/cloud/findings", headers=AUTH_HEADERS)
        assert r.status_code == 200

    def test_cloud_findings_shape(self, client):
        r = client.get("/api/cloud/findings", headers=AUTH_HEADERS)
        body = r.json()
        assert "findings" in body
        assert "total" in body
        assert "page" in body
        assert isinstance(body["findings"], list)

    def test_cloud_findings_default_page(self, client):
        r = client.get("/api/cloud/findings", headers=AUTH_HEADERS)
        assert r.json()["page"] == 1

    def test_cloud_findings_filter_by_type(self, client):
        r = client.get("/api/cloud/findings?type=iam", headers=AUTH_HEADERS)
        assert r.status_code == 200
        for f in r.json()["findings"]:
            assert f["type"] == "iam"

    def test_cloud_findings_filter_by_severity(self, client):
        r = client.get("/api/cloud/findings?severity=HIGH", headers=AUTH_HEADERS)
        assert r.status_code == 200
        for f in r.json()["findings"]:
            assert f["severity"] == "HIGH"

    def test_cloud_findings_pagination(self, client):
        r = client.get("/api/cloud/findings?limit=2&page=1", headers=AUTH_HEADERS)
        assert r.status_code == 200
        assert len(r.json()["findings"]) <= 2

    def test_cloud_findings_requires_auth(self, client):
        r = client.get("/api/cloud/findings")
        assert r.status_code in (401, 403)


# ─── 5. POST /api/scan/all ───────────────────────────────────────────────────

class TestScanAll:
    def test_scan_all_no_files_returns_200(self, client):
        r = client.post("/api/scan/all?run_iam=false", headers=AUTH_HEADERS)
        assert r.status_code == 200

    def test_scan_all_response_shape(self, client):
        r = client.post("/api/scan/all?run_iam=false", headers=AUTH_HEADERS)
        body = r.json()
        assert "code" in body
        assert "iac" in body
        assert "iam" in body
        assert "total" in body
        assert "elapsed_ms" in body

    def test_scan_all_with_iac_file(self, client):
        tf = (
            'resource "aws_iam_policy" "admin" { policy = "{\"Statement\":[{\"Action\":\"*\",\"Resource\":\"*\"}]}" }'
        ).encode()
        r = client.post(
            "/api/scan/all?run_iam=false",
            files={"iac_file": ("infra.tf", tf, "text/plain")},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200
        body = r.json()
        # IaC wildcard policy should be detected
        assert isinstance(body["iac"], list)

    def test_scan_all_requires_auth(self, client):
        r = client.post("/api/scan/all")
        assert r.status_code in (401, 403)


# ─── 6. POST /api/settings/llm-provider ──────────────────────────────────────

class TestLLMProvider:
    def test_switch_to_groq(self, client):
        r = client.post(
            "/api/settings/llm-provider",
            json={"provider": "groq"},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200
        body = r.json()
        assert body["provider"] == "groq"
        assert body["status"] == "ok"

    def test_switch_to_bedrock(self, client):
        r = client.post(
            "/api/settings/llm-provider",
            json={"provider": "bedrock"},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200
        assert r.json()["provider"] == "bedrock"

    def test_switch_to_gemini(self, client):
        r = client.post(
            "/api/settings/llm-provider",
            json={"provider": "gemini"},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200

    def test_switch_to_anthropic(self, client):
        r = client.post(
            "/api/settings/llm-provider",
            json={"provider": "anthropic"},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200

    def test_switch_to_grok(self, client):
        r = client.post(
            "/api/settings/llm-provider",
            json={"provider": "grok"},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200

    def test_invalid_provider_rejected(self, client):
        r = client.post(
            "/api/settings/llm-provider",
            json={"provider": "openai"},   # not in allowed set
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 422   # Pydantic validation error

    def test_requires_auth(self, client):
        r = client.post("/api/settings/llm-provider", json={"provider": "groq"})
        assert r.status_code in (401, 403)


# ─── 7. POST /api/org/config ─────────────────────────────────────────────────

class TestOrgConfig:
    BASE_PAYLOAD = {
        "org_name": "AcmeCorp",
        "language": "python",
        "banned_patterns": ["eval(", "exec(", "pickle.load"],
        "approved_libraries": ["boto3", "requests"],
        "custom_rules": [
            {"name": "no-hardcoded-keys", "pattern": "AKIA[0-9A-Z]{16}", "severity": "CRITICAL", "files": "**/*.py"},
        ],
        "severity_overrides": {"SQL_INJECTION": "CRITICAL"},
        "coding_style_notes": "Follow PEP8, use type hints everywhere.",
    }

    def test_org_config_returns_200(self, client):
        r = client.post("/api/org/config", json=self.BASE_PAYLOAD, headers=AUTH_HEADERS)
        assert r.status_code == 200

    def test_org_config_response_shape(self, client):
        r = client.post("/api/org/config", json=self.BASE_PAYLOAD, headers=AUTH_HEADERS)
        body = r.json()
        assert "status" in body
        assert "org_name" in body
        assert "rules_loaded" in body
        assert "banned_patterns_loaded" in body

    def test_org_config_counts_match(self, client):
        r = client.post("/api/org/config", json=self.BASE_PAYLOAD, headers=AUTH_HEADERS)
        body = r.json()
        assert body["org_name"] == "AcmeCorp"
        assert body["rules_loaded"] == 1          # 1 custom rule
        assert body["banned_patterns_loaded"] == 3  # 3 banned patterns

    def test_org_config_empty_payload(self, client):
        r = client.post("/api/org/config", json={}, headers=AUTH_HEADERS)
        assert r.status_code == 200
        body = r.json()
        assert body["rules_loaded"] == 0
        assert body["banned_patterns_loaded"] == 0

    def test_org_config_requires_auth(self, client):
        r = client.post("/api/org/config", json=self.BASE_PAYLOAD)
        assert r.status_code in (401, 403)
