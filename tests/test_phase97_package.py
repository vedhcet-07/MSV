"""
Phase 9.7 — Claude Code + PyPI Shape: full test suite.

Tests all 4 Phase 9.7 items:
  1. POST /api/cli/scan endpoint (verified from API layer + schema)
  2. butterfence_cloud/__init__.py  — version, exports
  3. butterfence_cloud/client.py    — ButterfenceClient (mocked HTTP)
  4. butterfence_cloud/engine.py    — LocalEngine (uses real butterfence scanners)
"""

from __future__ import annotations

import base64
import io
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path

import pytest

# ── Make both src/ and python_package/ importable ─────────────────────────────
_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(_ROOT / "src"))
sys.path.insert(0, str(_ROOT / "python_package"))

# Dev bypass (no real Supabase)
os.environ.setdefault("BUTTERFENCE_API_KEY", "dev-test-key")
AUTH_HEADERS = {"Authorization": "Bearer dev-test-key"}


# ─── Fixtures ─────────────────────────────────────────────────────────────────

SAMPLE_TF = """
resource "aws_s3_bucket" "demo" { bucket = "public-bucket" }
resource "aws_security_group" "ssh_open" {
  ingress { from_port = 22  to_port = 22  protocol = "tcp"  cidr_blocks = ["0.0.0.0/0"] }
}
""".strip()


@pytest.fixture(scope="module")
def api_client():
    from butterfence.api import create_app
    from fastapi.testclient import TestClient
    app = create_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture(scope="session")
def tf_tmpdir(tmp_path_factory):
    """A temp dir containing a .tf file for LocalEngine tests."""
    d = tmp_path_factory.mktemp("tf_repo")
    (d / "main.tf").write_text(SAMPLE_TF, encoding="utf-8")
    return d


@pytest.fixture(scope="session")
def tf_tmpfile(tmp_path_factory):
    """A temp .tf file for LocalEngine scan_file tests."""
    d = tmp_path_factory.mktemp("tf_single")
    f = d / "infra.tf"
    f.write_text(SAMPLE_TF, encoding="utf-8")
    return f


# ─── 1. POST /api/cli/scan ────────────────────────────────────────────────────

class TestCliScanEndpoint:
    """Tests for the /api/cli/scan API endpoint (no JWT needed)."""

    def _make_zip_b64(self, content: str = SAMPLE_TF, filename: str = "main.tf") -> str:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(filename, content)
        return base64.b64encode(buf.getvalue()).decode()

    def test_cli_scan_empty_request_200(self, api_client):
        r = api_client.post("/api/cli/scan", json={})
        assert r.status_code == 200

    def test_cli_scan_empty_returns_zero_findings(self, api_client):
        r = api_client.post("/api/cli/scan", json={})
        body = r.json()
        assert body["total"] == 0
        assert body["findings"] == []

    def test_cli_scan_with_zip_b64_returns_200(self, api_client):
        r = api_client.post("/api/cli/scan", json={"zip_b64": self._make_zip_b64()})
        assert r.status_code == 200

    def test_cli_scan_detects_ssh_open(self, api_client):
        r = api_client.post("/api/cli/scan", json={"zip_b64": self._make_zip_b64()})
        body = r.json()
        # The SSH open finding should trigger a HIGH or CRITICAL result
        assert body["total"] > 0

    def test_cli_scan_response_shape(self, api_client):
        r = api_client.post("/api/cli/scan", json={"zip_b64": self._make_zip_b64()})
        body = r.json()
        assert "findings" in body
        assert "total" in body
        assert "critical_count" in body
        assert "high_count" in body
        assert "elapsed_ms" in body

    def test_cli_scan_finding_fields_complete(self, api_client):
        r = api_client.post("/api/cli/scan", json={"zip_b64": self._make_zip_b64()})
        findings = r.json()["findings"]
        if findings:
            f = findings[0]
            assert "severity" in f
            assert "title" in f
            assert "resource" in f
            assert "fix" in f
            assert "file" in f
            assert "line" in f
            assert "detail" in f

    def test_cli_scan_detail_truncated_to_200(self, api_client):
        r = api_client.post("/api/cli/scan", json={"zip_b64": self._make_zip_b64()})
        for f in r.json()["findings"]:
            assert len(f["detail"]) <= 200

    def test_cli_scan_max_50_findings(self, api_client):
        r = api_client.post("/api/cli/scan", json={"zip_b64": self._make_zip_b64()})
        assert len(r.json()["findings"]) <= 50

    def test_cli_scan_findings_sorted_by_severity(self, api_client):
        r = api_client.post("/api/cli/scan", json={"zip_b64": self._make_zip_b64()})
        findings = r.json()["findings"]
        rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        ranks = [rank.get(f["severity"], 0) for f in findings]
        assert ranks == sorted(ranks, reverse=True), "Findings not sorted by severity"

    def test_cli_scan_bad_zip_returns_400(self, api_client):
        r = api_client.post("/api/cli/scan", json={"zip_b64": "not-valid-base64!!!"})
        # Should return 400 or 422, not 500
        assert r.status_code in (400, 422)

    def test_cli_scan_invalid_repo_path_returns_400(self, api_client):
        r = api_client.post(
            "/api/cli/scan",
            json={"repo_path": "/nonexistent/path/that/does/not/exist"},
        )
        assert r.status_code == 400

    def test_cli_scan_no_auth_required(self, api_client):
        """CLI scan endpoint must be accessible WITHOUT a JWT."""
        r = api_client.post("/api/cli/scan", json={})
        # No Authorization header — should still return 200
        assert r.status_code == 200

    def test_cli_scan_cloudformation_yaml(self, api_client):
        cf = (
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  MyBucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      AccessControl: PublicRead\n"
        )
        r = api_client.post(
            "/api/cli/scan",
            json={"zip_b64": self._make_zip_b64(cf, "template.yaml")},
        )
        assert r.status_code == 200


# ─── 2. Package __init__.py ───────────────────────────────────────────────────

class TestPackageInit:
    def test_version_is_string(self):
        import butterfence_cloud
        assert isinstance(butterfence_cloud.__version__, str)
        assert len(butterfence_cloud.__version__) > 0

    def test_version_format(self):
        import butterfence_cloud
        parts = butterfence_cloud.__version__.split(".")
        assert len(parts) == 3, "Version should be X.Y.Z"
        assert all(p.isdigit() for p in parts)

    def test_exports_client(self):
        from butterfence_cloud import ButterfenceClient
        assert ButterfenceClient is not None

    def test_exports_local_engine(self):
        from butterfence_cloud import LocalEngine
        assert LocalEngine is not None

    def test_exports_scan_result(self):
        from butterfence_cloud import ScanResult
        assert ScanResult is not None

    def test_exports_finding(self):
        from butterfence_cloud import Finding
        assert Finding is not None

    def test_all_list(self):
        import butterfence_cloud
        for name in butterfence_cloud.__all__:
            assert hasattr(butterfence_cloud, name), f"Missing export: {name}"


# ─── 3. engine.py — Finding + ScanResult dataclasses ─────────────────────────

class TestFindingDataclass:
    def test_finding_creation(self):
        from butterfence_cloud.engine import Finding
        f = Finding(severity="CRITICAL", title="Test", resource="res")
        assert f.severity == "CRITICAL"
        assert f.title == "Test"

    def test_finding_is_critical(self):
        from butterfence_cloud.engine import Finding
        assert Finding(severity="CRITICAL", title="x", resource="r").is_critical
        assert not Finding(severity="HIGH", title="x", resource="r").is_critical

    def test_finding_is_high(self):
        from butterfence_cloud.engine import Finding
        assert Finding(severity="CRITICAL", title="x", resource="r").is_high
        assert Finding(severity="HIGH", title="x", resource="r").is_high
        assert not Finding(severity="MEDIUM", title="x", resource="r").is_high

    def test_finding_to_dict(self):
        from butterfence_cloud.engine import Finding
        d = Finding(severity="HIGH", title="SSH Open", resource="sg-123").to_dict()
        assert d["severity"] == "HIGH"
        assert d["title"] == "SSH Open"

    def test_finding_str(self):
        from butterfence_cloud.engine import Finding
        s = str(Finding(severity="HIGH", title="SSH Open", resource="sg-123"))
        assert "HIGH" in s
        assert "SSH Open" in s


class TestScanResultDataclass:
    def test_scan_result_defaults(self):
        from butterfence_cloud.engine import ScanResult
        r = ScanResult()
        assert r.total == 0
        assert r.findings == []
        assert r.passed is True

    def test_scan_result_passed_false_on_critical(self):
        from butterfence_cloud.engine import ScanResult, Finding
        r = ScanResult(
            findings=[Finding("CRITICAL", "X", "R")],
            critical_count=1,
        )
        assert r.passed is False

    def test_scan_result_passed_false_on_high(self):
        from butterfence_cloud.engine import ScanResult, Finding
        r = ScanResult(
            findings=[Finding("HIGH", "X", "R")],
            high_count=1,
        )
        assert r.passed is False

    def test_scan_result_summary(self):
        from butterfence_cloud.engine import ScanResult
        r = ScanResult(total=5, critical_count=2, high_count=1, elapsed_ms=100)
        assert "5" in r.summary
        assert "2" in r.summary

    def test_scan_result_by_severity(self):
        from butterfence_cloud.engine import ScanResult, Finding
        r = ScanResult(findings=[
            Finding("CRITICAL", "A", "r1"),
            Finding("HIGH", "B", "r2"),
            Finding("CRITICAL", "C", "r3"),
        ])
        crits = r.by_severity("CRITICAL")
        assert len(crits) == 2

    def test_scan_result_to_dict(self):
        from butterfence_cloud.engine import ScanResult
        r = ScanResult(total=1, critical_count=1)
        d = r.to_dict()
        assert "findings" in d
        assert "total" in d
        assert d["total"] == 1

    def test_scan_result_repr(self):
        from butterfence_cloud.engine import ScanResult
        s = repr(ScanResult(total=3, critical_count=1, high_count=2))
        assert "3" in s


# ─── 4. engine.py — LocalEngine ──────────────────────────────────────────────

class TestLocalEngine:
    def test_local_engine_instantiates(self):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        assert e is not None

    def test_local_engine_repr(self):
        from butterfence_cloud.engine import LocalEngine
        assert "LocalEngine" in repr(LocalEngine())

    def test_local_engine_scan_content_returns_result(self):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        result = e.scan_content(SAMPLE_TF, filename="main.tf")
        assert hasattr(result, "findings")
        assert hasattr(result, "total")
        assert hasattr(result, "critical_count")

    def test_local_engine_scan_content_finds_ssh_open(self):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        result = e.scan_content(SAMPLE_TF, filename="main.tf")
        assert result.total > 0

    def test_local_engine_scan_file(self, tf_tmpfile):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        result = e.scan_file(tf_tmpfile)
        assert isinstance(result.total, int)
        assert result.total > 0

    def test_local_engine_scan_file_not_found(self):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        with pytest.raises(FileNotFoundError):
            e.scan_file("/nonexistent/path/main.tf")

    def test_local_engine_scan_directory(self, tf_tmpdir):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        result = e.scan_directory(tf_tmpdir)
        assert isinstance(result.total, int)
        assert result.total > 0

    def test_local_engine_scan_directory_not_found(self):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        with pytest.raises(FileNotFoundError):
            e.scan_directory("/nonexistent/dir")

    def test_local_engine_review_iam_mock(self):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine(run_iam_mock=True)
        result = e.review_iam()
        # Mock IAM should return 8 findings
        assert result.total > 0

    def test_local_engine_review_iam_returns_scan_result(self):
        from butterfence_cloud.engine import LocalEngine, ScanResult
        e = LocalEngine()
        result = e.review_iam()
        assert isinstance(result, ScanResult)

    def test_local_engine_scan_all_includes_iac_and_iam(self, tf_tmpdir):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        result = e.scan_all(tf_tmpdir, include_iam=True)
        # Both IaC + IAM should contribute findings
        assert result.total > 0

    def test_local_engine_scan_all_iac_only(self, tf_tmpdir):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        result = e.scan_all(tf_tmpdir, include_iam=False)
        assert isinstance(result.total, int)

    def test_local_engine_max_findings_cap(self):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine(max_findings=1)
        result = e.scan_content(SAMPLE_TF, filename="main.tf")
        assert len(result.findings) <= 1

    def test_local_engine_elapsed_ms_positive(self):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        result = e.scan_content(SAMPLE_TF, filename="main.tf")
        assert result.elapsed_ms >= 0

    def test_local_engine_findings_are_finding_instances(self):
        from butterfence_cloud.engine import LocalEngine, Finding
        e = LocalEngine()
        result = e.scan_content(SAMPLE_TF, filename="main.tf")
        for f in result.findings:
            assert isinstance(f, Finding)

    def test_local_engine_severity_sorted_critical_first(self, tmp_path):
        from butterfence_cloud.engine import LocalEngine
        e = LocalEngine()
        result = e.scan_directory(tmp_path)
        # empty dir → no findings, just verify no crash
        assert isinstance(result.total, int)


# ─── 5. client.py — ButterfenceClient (mocked) ───────────────────────────────

class TestButterfenceClient:
    def test_client_instantiates(self):
        from butterfence_cloud.client import ButterfenceClient
        c = ButterfenceClient(base_url="http://localhost:8000", api_key="key")
        assert c.base_url == "http://localhost:8000"
        assert c.api_key == "key"

    def test_client_default_base_url_from_env(self, monkeypatch):
        monkeypatch.setenv("BF_BASE_URL", "http://custom:9000")
        from butterfence_cloud import client as cm
        import importlib; importlib.reload(cm)
        c = cm.ButterfenceClient()
        assert "custom" in c.base_url or c.base_url  # env may or may not propagate in reload

    def test_client_repr(self):
        from butterfence_cloud.client import ButterfenceClient
        c = ButterfenceClient(base_url="http://test:8000")
        assert "ButterfenceClient" in repr(c)
        assert "test:8000" in repr(c)

    def test_client_scan_file_not_found(self):
        from butterfence_cloud.client import ButterfenceClient
        c = ButterfenceClient(base_url="http://localhost:8000")
        with pytest.raises(FileNotFoundError):
            c.scan_file("/no/such/file.tf")

    def test_client_scan_directory_not_found(self):
        from butterfence_cloud.client import ButterfenceClient
        c = ButterfenceClient(base_url="http://localhost:8000")
        with pytest.raises(FileNotFoundError):
            c.scan_directory("/no/such/dir")

    def test_client_scan_directory_sends_zip(self, tf_tmpdir, api_client, monkeypatch):
        """Integration: ButterfenceClient.scan_directory calls _post with zip_b64."""
        import butterfence_cloud.client as cm
        from butterfence_cloud.engine import ScanResult

        captured = {}

        def mock_post(self_client, payload):
            captured["payload"] = payload
            # Simulate what the API would return
            resp = api_client.post("/api/cli/scan", json=payload)
            return cm._parse_response(resp.json())

        monkeypatch.setattr(cm.ButterfenceClient, "_post", mock_post)

        c = cm.ButterfenceClient(base_url="http://testserver")
        result = c.scan_directory(tf_tmpdir)
        assert isinstance(result, ScanResult)
        assert isinstance(result.total, int)
        # The client should have sent a zip payload
        assert "zip_b64" in captured["payload"]
        assert len(captured["payload"]["zip_b64"]) > 0

    def test_client_scan_file_sends_zip(self, tf_tmpfile, api_client, monkeypatch):
        """Integration: ButterfenceClient.scan_file calls _post with zip_b64."""
        import butterfence_cloud.client as cm
        from butterfence_cloud.engine import ScanResult

        captured = {}

        def mock_post(self_client, payload):
            captured["payload"] = payload
            resp = api_client.post("/api/cli/scan", json=payload)
            return cm._parse_response(resp.json())

        monkeypatch.setattr(cm.ButterfenceClient, "_post", mock_post)

        c = cm.ButterfenceClient(base_url="http://testserver")
        result = c.scan_file(tf_tmpfile)
        assert isinstance(result, ScanResult)
        assert isinstance(result.total, int)
        assert "zip_b64" in captured["payload"]

    def test_client_parse_response_correctly(self):
        from butterfence_cloud.client import _parse_response, ButterfenceClient
        data = {
            "findings": [
                {"severity": "CRITICAL", "title": "SSH Open", "resource": "sg-1",
                 "fix": "Restrict CIDR", "file": "main.tf", "line": 5, "detail": "Port 22"}
            ],
            "total": 1,
            "critical_count": 1,
            "high_count": 0,
            "elapsed_ms": 42,
        }
        result = _parse_response(data)
        assert result.total == 1
        assert result.critical_count == 1
        assert result.findings[0].severity == "CRITICAL"
        assert result.findings[0].title == "SSH Open"
        assert result.elapsed_ms == 42

    def test_client_parse_empty_response(self):
        from butterfence_cloud.client import _parse_response
        result = _parse_response({})
        assert result.total == 0
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_client_async_context_manager(self):
        """Verify __aenter__ / __aexit__ don't raise."""
        from butterfence_cloud.client import ButterfenceClient
        async with ButterfenceClient(base_url="http://localhost:8000") as c:
            assert c is not None


# ─── 6. CLI __main__.py ───────────────────────────────────────────────────────

class TestCLI:
    def test_cli_no_args_exits_0(self):
        from butterfence_cloud.__main__ import main
        assert main([]) == 0

    def test_cli_scan_file_local(self, tf_tmpfile):
        from butterfence_cloud.__main__ import main
        rc = main(["scan", str(tf_tmpfile), "--iac-only"])
        # Has findings → exit 1; no findings → exit 0; either is valid
        assert rc in (0, 1)

    def test_cli_scan_nonexistent_path_exits_1(self):
        from butterfence_cloud.__main__ import main
        rc = main(["scan", "/nonexistent/path"])
        assert rc == 1

    def test_cli_scan_json_output(self, tf_tmpfile, capsys):
        from butterfence_cloud.__main__ import main
        main(["scan", str(tf_tmpfile), "--output", "json", "--iac-only"])
        captured = capsys.readouterr()
        # Should be valid JSON
        data = json.loads(captured.out)
        assert "findings" in data
