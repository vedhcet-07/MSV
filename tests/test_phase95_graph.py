"""
Phase 9.5 — Security Graph: integration and unit tests.

Tests all 7 Phase 9.5 items:
  - butterfence.graph.store         (save_graph / load_graph)
  - butterfence.graph.builder       (build_graph_nx / graph_to_cytoscape)
  - butterfence.graph.blast_radius  (compute_blast_radius)
  - butterfence.graph.simulator     (simulate_attack_path)
  - butterfence.graph.__init__      (build_graph / get_graph_data /
                                     get_blast_radius / simulate_attack)
  - POST /api/graph/build
  - GET  /api/graph/data
  - POST /api/graph/blast-radius
  - POST /api/graph/simulate
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

# Make sure the src/ tree is importable when running pytest from project root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

# Dev bypass — no real Supabase, API key acts as JWT
os.environ.setdefault("BUTTERFENCE_API_KEY", "bf-dev-key-change-me")
AUTH_HEADERS = {"Authorization": "Bearer bf-dev-key-change-me"}

# Point to a throwaway SQLite DB so tests don't pollute the real one
_TMPDIR = tempfile.mkdtemp(prefix="bf_graph_test_")
os.environ["BUTTERFENCE_PROJECT_DIR"] = _TMPDIR


# ─── Shared fixtures ──────────────────────────────────────────────────────────

SAMPLE_PY = """
import os
import boto3
from pathlib import Path

def upload_file(bucket, key, data):
    s3 = boto3.client('s3')
    s3.put_object(Bucket=bucket, Key=key, Body=data)

def delete_file(bucket, key):
    s3 = boto3.client('s3')
    s3.delete_object(Bucket=bucket, Key=key)
""".strip()

SAMPLE_TF = """
resource "aws_s3_bucket" "demo" {
  bucket = "my-public-bucket"
}

resource "aws_security_group" "ssh_open" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "admin" {
  policy = jsonencode({
    Statement = [{
      Action   = "*"
      Resource = "*"
    }]
  })
}
""".strip()

SAMPLE_FINDINGS = [
    {
        "type": "iac", "severity": "CRITICAL", "resource": "aws_s3_bucket.demo",
        "title": "S3 bucket publicly accessible", "cvss": 9.8, "fix": "Add block_public_acls",
        "file": "main.tf", "line": 1, "detail": "Public ACL detected",
    },
    {
        "type": "iac", "severity": "HIGH", "resource": "aws_security_group.ssh_open",
        "title": "SSH open to 0.0.0.0/0", "cvss": 8.0, "fix": "Restrict CIDR",
        "file": "main.tf", "line": 8, "detail": "Port 22 open globally",
    },
    {
        "type": "iam", "severity": "CRITICAL",
        "resource": "arn:aws:iam::123456789:policy/admin",
        "title": "Wildcard IAM Action", "cvss": 9.1, "fix": "Scope down actions",
        "file": "", "line": 0, "detail": "Action:* detected",
    },
]


@pytest.fixture(scope="module")
def client():
    from butterfence.api import create_app
    from fastapi.testclient import TestClient
    app = create_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


# ─── 1. store.py ─────────────────────────────────────────────────────────────

class TestStore:
    USER_ID = "store-test-user-001"

    NODES = [
        {"id": "main.tf", "label": "main.tf", "type": "file", "color": "red",
         "findings_count": 2, "cvss_max": 9.8},
        {"id": "aws_s3_bucket.demo", "label": "aws_s3_bucket.demo", "type": "resource",
         "color": "red", "findings_count": 1, "cvss_max": 9.8},
    ]
    EDGES = [
        {"source": "main.tf", "target": "aws_s3_bucket.demo", "label": "defines"},
    ]

    def test_save_and_load_roundtrip(self):
        from butterfence.graph.store import save_graph, load_graph
        save_graph(self.USER_ID, self.NODES, self.EDGES, scan_session="s1")
        nodes, edges, session = load_graph(self.USER_ID)
        assert len(nodes) == 2
        assert len(edges) == 1
        assert session == "s1"

    def test_load_returns_empty_for_unknown_user(self):
        from butterfence.graph.store import load_graph
        nodes, edges, session = load_graph("no-such-user")
        assert nodes == []
        assert edges == []
        assert session == ""

    def test_save_overwrites_previous(self):
        from butterfence.graph.store import save_graph, load_graph
        save_graph(self.USER_ID, self.NODES[:1], [], scan_session="s2")
        nodes, edges, session = load_graph(self.USER_ID)
        assert len(nodes) == 1
        assert session == "s2"

    def test_nodes_and_edges_serialise_correctly(self):
        from butterfence.graph.store import save_graph, load_graph
        save_graph(self.USER_ID, self.NODES, self.EDGES, scan_session="s3")
        nodes, edges, _ = load_graph(self.USER_ID)
        assert nodes[0]["id"] in ("main.tf", "aws_s3_bucket.demo")
        assert edges[0]["label"] == "defines"


# ─── 2. builder.py ───────────────────────────────────────────────────────────

class TestBuilder:
    def test_build_graph_nx_returns_none_gracefully_without_nx(self, monkeypatch):
        """If networkx isn't installed the builder returns None without raising."""
        import butterfence.graph.builder as bmod
        orig = bmod._HAS_NX
        try:
            bmod._HAS_NX = False
            result = bmod.build_graph_nx(code_content=SAMPLE_PY)
            assert result is None
        finally:
            bmod._HAS_NX = orig

    def test_build_graph_nx_from_code(self):
        from butterfence.graph.builder import build_graph_nx
        G = build_graph_nx(code_content=SAMPLE_PY, code_filename="app.py")
        assert G is not None
        assert "app.py" in G.nodes

    def test_build_graph_nx_from_iac(self):
        from butterfence.graph.builder import build_graph_nx
        G = build_graph_nx(iac_content=SAMPLE_TF, iac_filename="main.tf")
        assert G is not None
        assert "main.tf" in G.nodes
        # Resource nodes should have been added
        resource_nodes = [n for n in G.nodes if "aws_s3_bucket" in n]
        assert len(resource_nodes) >= 1

    def test_build_graph_nx_attaches_findings(self):
        from butterfence.graph.builder import build_graph_nx
        G = build_graph_nx(
            iac_content=SAMPLE_TF, iac_filename="main.tf",
            findings=SAMPLE_FINDINGS,
        )
        assert G is not None
        s3_node = G.nodes.get("aws_s3_bucket.demo", {})
        assert s3_node.get("color") in ("red", "orange")

    def test_build_graph_nx_colors_critical_red(self):
        from butterfence.graph.builder import build_graph_nx
        G = build_graph_nx(
            iac_content=SAMPLE_TF, iac_filename="main.tf",
            findings=SAMPLE_FINDINGS,
        )
        s3_data = G.nodes.get("aws_s3_bucket.demo", {})
        assert s3_data.get("color") == "red"

    def test_graph_to_cytoscape_returns_lists(self):
        from butterfence.graph.builder import build_graph_nx, graph_to_cytoscape
        G = build_graph_nx(iac_content=SAMPLE_TF, iac_filename="main.tf")
        nodes, edges = graph_to_cytoscape(G)
        assert isinstance(nodes, list)
        assert isinstance(edges, list)
        assert len(nodes) > 0

    def test_graph_to_cytoscape_node_shape(self):
        from butterfence.graph.builder import build_graph_nx, graph_to_cytoscape
        G = build_graph_nx(iac_content=SAMPLE_TF, iac_filename="main.tf")
        nodes, _ = graph_to_cytoscape(G)
        node = nodes[0]
        assert "id" in node
        assert "label" in node
        assert "type" in node
        assert "color" in node
        assert "findings_count" in node
        assert "cvss_max" in node

    def test_graph_to_cytoscape_edge_shape(self):
        from butterfence.graph.builder import build_graph_nx, graph_to_cytoscape
        G = build_graph_nx(iac_content=SAMPLE_TF, iac_filename="main.tf")
        _, edges = graph_to_cytoscape(G)
        if edges:
            edge = edges[0]
            assert "source" in edge
            assert "target" in edge
            assert "label" in edge

    def test_graph_to_cytoscape_handles_none(self):
        from butterfence.graph.builder import graph_to_cytoscape
        nodes, edges = graph_to_cytoscape(None)
        assert nodes == []
        assert edges == []

    def test_python_import_edges_created(self):
        from butterfence.graph.builder import build_graph_nx
        G = build_graph_nx(code_content=SAMPLE_PY, code_filename="app.py")
        # Should have import edge to boto3.py or os.py
        out_edges = list(G.successors("app.py"))
        assert len(out_edges) >= 1

    def test_python_function_nodes_created(self):
        from butterfence.graph.builder import build_graph_nx
        G = build_graph_nx(code_content=SAMPLE_PY, code_filename="app.py")
        fn_nodes = [n for n in G.nodes if "::" in n]
        assert any("upload_file" in n for n in fn_nodes)


# ─── 3. blast_radius.py ──────────────────────────────────────────────────────

class TestBlastRadius:
    NODES = [
        {"id": "main.tf", "label": "main.tf", "type": "file",
         "color": "red", "findings": [{"severity": "CRITICAL"}], "cvss_max": 9.8},
        {"id": "aws_s3_bucket.demo", "label": "aws_s3_bucket.demo", "type": "resource",
         "color": "red", "findings": [{"severity": "HIGH"}], "cvss_max": 8.0},
        {"id": "aws_security_group.ssh_open", "label": "sg", "type": "resource",
         "color": "red", "findings": [{"severity": "HIGH"}], "cvss_max": 7.5},
        {"id": "aws_iam_policy.admin", "label": "admin", "type": "resource",
         "color": "orange", "findings": [{"severity": "MEDIUM"}], "cvss_max": 5.0},
        {"id": "clean_resource", "label": "clean", "type": "resource",
         "color": "green", "findings": [], "cvss_max": 0.0},
    ]
    EDGES = [
        {"source": "main.tf", "target": "aws_s3_bucket.demo", "label": "defines"},
        {"source": "main.tf", "target": "aws_security_group.ssh_open", "label": "defines"},
        {"source": "main.tf", "target": "aws_iam_policy.admin", "label": "defines"},
    ]

    def test_blast_radius_start_in_red(self):
        from butterfence.graph.blast_radius import compute_blast_radius
        result = compute_blast_radius(self.NODES, self.EDGES, "main.tf")
        assert "main.tf" in result["red"]

    def test_blast_radius_direct_vulnerable_neighbours_red(self):
        from butterfence.graph.blast_radius import compute_blast_radius
        result = compute_blast_radius(self.NODES, self.EDGES, "main.tf")
        # Direct HIGH neighbours should also be red
        assert "aws_s3_bucket.demo" in result["red"] or "aws_s3_bucket.demo" in result["orange"]

    def test_blast_radius_clean_nodes_green(self):
        from butterfence.graph.blast_radius import compute_blast_radius
        result = compute_blast_radius(self.NODES, self.EDGES, "main.tf")
        assert "clean_resource" in result["green"]

    def test_blast_radius_total_affected_positive(self):
        from butterfence.graph.blast_radius import compute_blast_radius
        result = compute_blast_radius(self.NODES, self.EDGES, "main.tf")
        assert result["total_affected"] > 0

    def test_blast_radius_result_shape(self):
        from butterfence.graph.blast_radius import compute_blast_radius
        result = compute_blast_radius(self.NODES, self.EDGES, "main.tf")
        assert "node_id" in result
        assert "red" in result
        assert "orange" in result
        assert "green" in result
        assert "total_affected" in result

    def test_blast_radius_empty_graph(self):
        from butterfence.graph.blast_radius import compute_blast_radius
        result = compute_blast_radius([], [], "any_node")
        assert result["total_affected"] == 0
        assert result["red"] == []

    def test_blast_radius_unknown_start_node(self):
        from butterfence.graph.blast_radius import compute_blast_radius
        result = compute_blast_radius(self.NODES, self.EDGES, "does_not_exist")
        assert result["node_id"] == "does_not_exist"
        # start not in graph → nothing reachable
        assert result["total_affected"] == 0


# ─── 4. simulator.py ─────────────────────────────────────────────────────────

class TestSimulator:
    NODES = [
        {"id": "entry", "label": "entry", "type": "file",
         "color": "red", "findings": [{"severity": "HIGH", "title": "Exposed endpoint"}], "cvss_max": 8.0},
        {"id": "pivot", "label": "pivot", "type": "resource",
         "color": "orange", "findings": [{"severity": "MEDIUM", "title": "Weak IAM"}], "cvss_max": 6.0},
        {"id": "crown_jewel", "label": "crown_jewel", "type": "iam_role",
         "color": "red", "findings": [{"severity": "CRITICAL", "title": "Admin role"}], "cvss_max": 9.9},
    ]
    EDGES = [
        {"source": "entry", "target": "pivot", "label": "has_permission"},
        {"source": "pivot", "target": "crown_jewel", "label": "escalates_to"},
    ]

    def test_simulate_returns_dict(self):
        from butterfence.graph.simulator import simulate_attack_path
        result = simulate_attack_path(self.NODES, self.EDGES, "entry")
        assert isinstance(result, dict)

    def test_simulate_shape(self):
        from butterfence.graph.simulator import simulate_attack_path
        result = simulate_attack_path(self.NODES, self.EDGES, "entry")
        assert "start_node" in result
        assert "path" in result
        assert "narrative" in result

    def test_simulate_start_node_first_in_path(self):
        from butterfence.graph.simulator import simulate_attack_path
        result = simulate_attack_path(self.NODES, self.EDGES, "entry")
        assert result["path"][0] == "entry"

    def test_simulate_path_reaches_high_severity(self):
        from butterfence.graph.simulator import simulate_attack_path
        result = simulate_attack_path(self.NODES, self.EDGES, "entry")
        # The critical node should be in the path (it's the highest target)
        assert "crown_jewel" in result["path"]

    def test_simulate_narrative_non_empty(self):
        from butterfence.graph.simulator import simulate_attack_path
        result = simulate_attack_path(self.NODES, self.EDGES, "entry")
        assert len(result["narrative"]) > 10

    def test_simulate_empty_graph_returns_gracefully(self):
        from butterfence.graph.simulator import simulate_attack_path
        result = simulate_attack_path([], [], "somenode")
        assert result["start_node"] == "somenode"
        assert isinstance(result["narrative"], str)

    def test_simulate_unknown_start_node_returns_gracefully(self):
        from butterfence.graph.simulator import simulate_attack_path
        result = simulate_attack_path(self.NODES, self.EDGES, "no_such_node")
        assert result["start_node"] == "no_such_node"
        assert isinstance(result["narrative"], str)


# ─── 5. graph __init__ public API ────────────────────────────────────────────

class TestGraphPublicAPI:
    USER_ID = "public-api-test-user-002"

    def test_build_graph_returns_dict(self):
        from butterfence.graph import build_graph
        result = build_graph(
            code_content=SAMPLE_PY, iac_content=SAMPLE_TF,
            user_id=self.USER_ID, code_filename="app.py", iac_filename="main.tf",
        )
        assert "nodes" in result
        assert "edges" in result
        assert "scan_session" in result

    def test_build_graph_persists_for_get_graph_data(self):
        from butterfence.graph import build_graph, get_graph_data
        build_graph(
            iac_content=SAMPLE_TF, user_id=self.USER_ID, iac_filename="main.tf"
        )
        data = get_graph_data(self.USER_ID)
        assert len(data["nodes"]) > 0

    def test_get_graph_data_empty_for_unknown_user(self):
        from butterfence.graph import get_graph_data
        data = get_graph_data("no-such-user-xyz")
        assert data["nodes"] == []
        assert data["edges"] == []

    def test_get_blast_radius_returns_dict(self):
        from butterfence.graph import build_graph, get_blast_radius
        built = build_graph(
            iac_content=SAMPLE_TF, user_id=self.USER_ID, iac_filename="main.tf"
        )
        start = built["nodes"][0]["id"] if built["nodes"] else "main.tf"
        result = get_blast_radius(start, self.USER_ID)
        assert "node_id" in result
        assert "red" in result
        assert "total_affected" in result

    def test_simulate_attack_returns_dict(self):
        from butterfence.graph import build_graph, simulate_attack
        built = build_graph(
            iac_content=SAMPLE_TF, user_id=self.USER_ID,
            iac_filename="main.tf", findings=SAMPLE_FINDINGS,
        )
        start = built["nodes"][0]["id"] if built["nodes"] else "main.tf"
        result = simulate_attack(start, self.USER_ID)
        assert "start_node" in result
        assert "path" in result
        assert "narrative" in result

    def test_simulate_attack_no_graph_returns_gracefully(self):
        from butterfence.graph import simulate_attack
        result = simulate_attack("anynode", "user-with-no-graph-abc")
        assert result["start_node"] == "anynode"
        assert "No graph available" in result["narrative"] or isinstance(result["narrative"], str)


# ─── 6. API endpoint tests ────────────────────────────────────────────────────

class TestGraphBuildEndpoint:
    TF_BYTES = SAMPLE_TF.encode()
    PY_BYTES = SAMPLE_PY.encode()

    def test_post_graph_build_returns_200(self, client):
        r = client.post(
            "/api/graph/build",
            files={"iac_file": ("main.tf", self.TF_BYTES, "text/plain")},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200

    def test_post_graph_build_response_has_nodes(self, client):
        r = client.post(
            "/api/graph/build",
            files={"iac_file": ("main.tf", self.TF_BYTES, "text/plain")},
            headers=AUTH_HEADERS,
        )
        body = r.json()
        assert "nodes" in body
        assert isinstance(body["nodes"], list)
        assert len(body["nodes"]) > 0

    def test_post_graph_build_response_has_edges(self, client):
        r = client.post(
            "/api/graph/build",
            files={"iac_file": ("main.tf", self.TF_BYTES, "text/plain")},
            headers=AUTH_HEADERS,
        )
        body = r.json()
        assert "edges" in body
        assert isinstance(body["edges"], list)

    def test_post_graph_build_with_code_file(self, client):
        r = client.post(
            "/api/graph/build",
            files={"code_file": ("app.py", self.PY_BYTES, "text/plain")},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200
        assert len(r.json()["nodes"]) > 0

    def test_post_graph_build_both_files(self, client):
        r = client.post(
            "/api/graph/build",
            files=[
                ("code_file", ("app.py", self.PY_BYTES, "text/plain")),
                ("iac_file", ("main.tf", self.TF_BYTES, "text/plain")),
            ],
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200

    def test_post_graph_build_no_files(self, client):
        r = client.post("/api/graph/build", headers=AUTH_HEADERS)
        assert r.status_code == 200

    def test_post_graph_build_requires_auth(self, client):
        r = client.post(
            "/api/graph/build",
            files={"iac_file": ("main.tf", self.TF_BYTES, "text/plain")},
        )
        assert r.status_code in (401, 403)


class TestGraphDataEndpoint:
    def test_get_graph_data_returns_200(self, client):
        r = client.get("/api/graph/data", headers=AUTH_HEADERS)
        assert r.status_code == 200

    def test_get_graph_data_shape(self, client):
        r = client.get("/api/graph/data", headers=AUTH_HEADERS)
        body = r.json()
        assert "nodes" in body
        assert "edges" in body

    def test_get_graph_data_after_build_has_content(self, client):
        # Build first
        client.post(
            "/api/graph/build",
            files={"iac_file": ("infra.tf", SAMPLE_TF.encode(), "text/plain")},
            headers=AUTH_HEADERS,
        )
        r = client.get("/api/graph/data", headers=AUTH_HEADERS)
        assert r.status_code == 200
        body = r.json()
        assert isinstance(body["nodes"], list)

    def test_get_graph_data_requires_auth(self, client):
        r = client.get("/api/graph/data")
        assert r.status_code in (401, 403)


class TestGraphBlastRadiusEndpoint:
    def test_blast_radius_returns_200(self, client):
        # Build a graph first
        built = client.post(
            "/api/graph/build",
            files={"iac_file": ("main.tf", SAMPLE_TF.encode(), "text/plain")},
            headers=AUTH_HEADERS,
        ).json()
        start = built["nodes"][0]["id"] if built.get("nodes") else "main.tf"

        r = client.post(
            "/api/graph/blast-radius",
            json={"node_id": start},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200

    def test_blast_radius_shape(self, client):
        built = client.post(
            "/api/graph/build",
            files={"iac_file": ("main.tf", SAMPLE_TF.encode(), "text/plain")},
            headers=AUTH_HEADERS,
        ).json()
        start = built["nodes"][0]["id"] if built.get("nodes") else "main.tf"

        r = client.post(
            "/api/graph/blast-radius",
            json={"node_id": start},
            headers=AUTH_HEADERS,
        )
        body = r.json()
        assert "node_id" in body
        assert "red" in body
        assert "orange" in body
        assert "green" in body
        assert "total_affected" in body

    def test_blast_radius_unknown_node(self, client):
        r = client.post(
            "/api/graph/blast-radius",
            json={"node_id": "nonexistent_node_xyz"},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200
        body = r.json()
        assert body["total_affected"] == 0

    def test_blast_radius_requires_auth(self, client):
        r = client.post("/api/graph/blast-radius", json={"node_id": "x"})
        assert r.status_code in (401, 403)


class TestGraphSimulateEndpoint:
    def test_simulate_returns_200(self, client):
        built = client.post(
            "/api/graph/build",
            files={"iac_file": ("main.tf", SAMPLE_TF.encode(), "text/plain")},
            headers=AUTH_HEADERS,
        ).json()
        start = built["nodes"][0]["id"] if built.get("nodes") else "main.tf"

        r = client.post(
            "/api/graph/simulate",
            json={"node_id": start},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 200

    def test_simulate_response_shape(self, client):
        built = client.post(
            "/api/graph/build",
            files={"iac_file": ("main.tf", SAMPLE_TF.encode(), "text/plain")},
            headers=AUTH_HEADERS,
        ).json()
        start = built["nodes"][0]["id"] if built.get("nodes") else "main.tf"

        r = client.post(
            "/api/graph/simulate",
            json={"node_id": start},
            headers=AUTH_HEADERS,
        )
        body = r.json()
        assert "start_node" in body
        assert "path" in body
        assert "narrative" in body

    def test_simulate_narrative_is_string(self, client):
        built = client.post(
            "/api/graph/build",
            files={"iac_file": ("main.tf", SAMPLE_TF.encode(), "text/plain")},
            headers=AUTH_HEADERS,
        ).json()
        start = built["nodes"][0]["id"] if built.get("nodes") else "main.tf"

        r = client.post("/api/graph/simulate", json={"node_id": start}, headers=AUTH_HEADERS)
        assert isinstance(r.json()["narrative"], str)
        assert len(r.json()["narrative"]) > 0

    def test_simulate_requires_auth(self, client):
        r = client.post("/api/graph/simulate", json={"node_id": "x"})
        assert r.status_code in (401, 403)
