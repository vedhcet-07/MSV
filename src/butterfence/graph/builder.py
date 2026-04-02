"""
Security graph builder for ButterFence.

Builds a networkx DiGraph from:
  - Python/JS source code  → AST-based import + function call edges
  - Terraform / CloudFormation IaC → resource dependency edges
  - IAM findings           → privilege escalation path edges

Node types:  file | resource | iam_role | function
Edge labels: imports | defines | has_permission | calls | depends_on

Node coloring (based on attached findings):
  red    → CRITICAL or HIGH severity finding
  orange → MEDIUM severity finding
  yellow → LOW severity finding
  green  → no findings (clean)
  grey   → infrastructure / unknown (no scan performed)

Public API
----------
  build_graph_nx(code_content, code_filename, iac_content, iac_filename,
                 findings) -> nx.DiGraph
  graph_to_cytoscape(G) -> tuple[list[dict], list[dict]]  (nodes, edges)
"""

from __future__ import annotations

import ast
import logging
import re
import uuid
from typing import Any

logger = logging.getLogger(__name__)

# Lazy import networkx so the module doesn't fail if networkx isn't installed yet
try:
    import networkx as nx
    _HAS_NX = True
except ImportError:
    _HAS_NX = False
    nx = None  # type: ignore


# ── Severity helpers ──────────────────────────────────────────────────────────

_SEVERITY_COLOR: dict[str, str] = {
    "CRITICAL": "red",
    "HIGH": "red",
    "MEDIUM": "orange",
    "LOW": "yellow",
}


def _color_for_severity(severity: str) -> str:
    return _SEVERITY_COLOR.get(severity.upper(), "green")


def _severity_rank(s: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(s.upper(), 0)


# ── Python/JS code parser ─────────────────────────────────────────────────────

def _parse_python_imports(code: str, filename: str) -> list[tuple[str, str]]:
    """
    Return list of (source_node_id, target_node_id) import edges.
    Uses Python AST; falls back to regex on SyntaxError.
    """
    edges: list[tuple[str, str]] = []
    src_id = filename

    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError:
        # Regex fallback for non-Python or very broken files
        for m in re.finditer(r'^\s*(?:import|from)\s+([\w.]+)', code, re.MULTILINE):
            module = m.group(1).replace(".", "/") + ".py"
            edges.append((src_id, module))
        return edges

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                target = alias.name.replace(".", "/") + ".py"
                edges.append((src_id, target))
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                target = node.module.replace(".", "/") + ".py"
                edges.append((src_id, target))

    return edges


def _parse_python_functions(code: str, filename: str) -> list[tuple[str, str, str]]:
    """
    Return list of (function_node_id, label, parent_node_id).
    E.g. ('main.py::upload_file', 'defines', 'main.py')
    """
    items: list[tuple[str, str, str]] = []
    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError:
        return items

    src_id = filename
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_id = f"{filename}::{node.name}"
            items.append((src_id, fn_id, "defines"))
    return items


# ── IaC parser ────────────────────────────────────────────────────────────────

# Terraform resource block: resource "aws_s3_bucket" "my_bucket" {
_TF_RESOURCE = re.compile(
    r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"', re.MULTILINE
)
# Terraform data source reference: var.bucket_name or data.xxx or module.yyy
_TF_DEPENDS = re.compile(r'\b(var|data|module)\.\w+', re.MULTILINE)
# CloudFormation resource: Type: AWS::S3::Bucket
_CF_RESOURCE = re.compile(
    r'^\s{2,4}(\w+):\s*\n\s+Type:\s*(AWS::\S+)', re.MULTILINE
)
# IAM policy references inside HCL: "${aws_iam_role.xxx.arn}"
_TF_REF = re.compile(r'\$\{([\w.]+)\}')


def _parse_iac(content: str, filename: str) -> tuple[list[dict], list[tuple[str, str, str]]]:
    """
    Returns:
      nodes  : list[dict]  {id, label, type}
      edges  : list[(source_id, target_id, label)]
    """
    nodes: list[dict] = []
    edges: list[tuple[str, str, str]] = []
    file_node_id = filename

    # Detect file type
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""

    if ext == "tf":
        for m in _TF_RESOURCE.finditer(content):
            res_type, res_name = m.group(1), m.group(2)
            node_id = f"{res_type}.{res_name}"
            nodes.append({"id": node_id, "label": node_id, "type": "resource"})
            edges.append((file_node_id, node_id, "defines"))

        # Cross-resource references inside HCL
        lines = content.split("\n")
        for i, line in enumerate(lines):
            for ref_m in re.finditer(r'(\w+\.\w+\.\w+)', line):
                parts = ref_m.group(1).split(".")
                if len(parts) == 3:
                    src_res = f"{parts[0]}.{parts[1]}"
                    edges.append((src_res, parts[2], "depends_on"))

    elif ext in ("yaml", "yml", "json"):
        for m in _CF_RESOURCE.finditer(content):
            logical_name, res_type = m.group(1), m.group(2)
            node_id = f"{logical_name} ({res_type})"
            nodes.append({"id": node_id, "label": node_id, "type": "resource"})
            edges.append((file_node_id, node_id, "defines"))

    return nodes, edges


# ── IAM findings parser ────────────────────────────────────────────────────────

def _parse_iam_findings(findings: list[dict]) -> tuple[list[dict], list[tuple[str, str, str]]]:
    """
    Build IAM role/policy nodes + privileged edges from IAM scan findings.
    Each finding's resource becomes a node; privilege escalation adds 'escalates_to' edges.
    """
    nodes: list[dict] = []
    edges: list[tuple[str, str, str]] = []
    seen: set[str] = set()

    for f in findings:
        if f.get("type") != "iam":
            continue
        resource = f.get("resource", "iam_unknown")
        if resource not in seen:
            seen.add(resource)
            # Determine node type from ARN shape
            node_type = "iam_role" if ":role/" in resource else "iam_policy"
            nodes.append({"id": resource, "label": resource.split("/")[-1], "type": node_type})

        # Privilege escalation finding → draw an edge to the escalation target
        title = f.get("title", "")
        if "PassRole" in title or "CreatePolicy" in title or "AttachUserPolicy" in title:
            target_id = f"privileged_action::{title.replace(' ', '_')}"
            if target_id not in seen:
                seen.add(target_id)
                nodes.append({"id": target_id, "label": title, "type": "resource"})
            edges.append((resource, target_id, "has_permission"))

    return nodes, edges


# ── Graph builder ─────────────────────────────────────────────────────────────

def build_graph_nx(
    code_content: str = "",
    code_filename: str = "code.py",
    iac_content: str = "",
    iac_filename: str = "main.tf",
    findings: list[dict] | None = None,
) -> Any:  # returns nx.DiGraph
    """
    Build a networkx DiGraph from code, IaC and findings.
    Returns an empty DiGraph if networkx isn't installed.
    """
    if not _HAS_NX:
        logger.warning("networkx not installed — returning empty graph")
        return None

    G = nx.DiGraph()
    findings = findings or []

    # ─── Code nodes ──────────────────────────────────────────────────────────
    if code_content.strip():
        G.add_node(code_filename, label=code_filename.split("/")[-1], type="file",
                   findings=[], color="grey", cvss_max=0.0)

        # Import edges
        import_edges = _parse_python_imports(code_content, code_filename)
        for src, tgt in import_edges:
            if not G.has_node(tgt):
                G.add_node(tgt, label=tgt.split("/")[-1], type="file",
                           findings=[], color="grey", cvss_max=0.0)
            G.add_edge(src, tgt, label="imports")

        # Function nodes
        fn_triples = _parse_python_functions(code_content, code_filename)
        for parent, fn_id, edge_label in fn_triples:
            if not G.has_node(fn_id):
                fn_name = fn_id.split("::")[-1]
                G.add_node(fn_id, label=fn_name, type="function",
                           findings=[], color="grey", cvss_max=0.0)
            G.add_edge(parent, fn_id, label=edge_label)

    # ─── IaC nodes ───────────────────────────────────────────────────────────
    if iac_content.strip():
        if not G.has_node(iac_filename):
            G.add_node(iac_filename, label=iac_filename.split("/")[-1], type="file",
                       findings=[], color="grey", cvss_max=0.0)

        iac_nodes, iac_edges = _parse_iac(iac_content, iac_filename)
        for n in iac_nodes:
            if not G.has_node(n["id"]):
                G.add_node(n["id"], label=n["label"], type=n["type"],
                           findings=[], color="grey", cvss_max=0.0)

        for src, tgt, label in iac_edges:
            # Ensure both sides exist
            for nid in (src, tgt):
                if not G.has_node(nid):
                    G.add_node(nid, label=nid.split("/")[-1], type="resource",
                               findings=[], color="grey", cvss_max=0.0)
            G.add_edge(src, tgt, label=label)

    # ─── IAM finding nodes ───────────────────────────────────────────────────
    iam_findings = [f for f in findings if f.get("type") == "iam"]
    if iam_findings:
        iam_nodes, iam_edges = _parse_iam_findings(iam_findings)
        for n in iam_nodes:
            if not G.has_node(n["id"]):
                G.add_node(n["id"], label=n["label"], type=n["type"],
                           findings=[], color="grey", cvss_max=0.0)
        for src, tgt, label in iam_edges:
            for nid in (src, tgt):
                if not G.has_node(nid):
                    G.add_node(nid, label=nid, type="resource",
                               findings=[], color="grey", cvss_max=0.0)
            G.add_edge(src, tgt, label=label)

    # ─── Attach findings to nodes ────────────────────────────────────────────
    for f in findings:
        # Match by resource name or file name
        resource = f.get("resource", "")
        file_ = f.get("file", "")
        severity = f.get("severity", "LOW")
        cvss = float(f.get("cvss", 0.0))

        for candidate in (resource, file_):
            if candidate and G.has_node(candidate):
                node_data = G.nodes[candidate]
                node_data["findings"].append(f)
                node_data["cvss_max"] = max(node_data.get("cvss_max", 0.0), cvss)
                # Upgrade color if this finding is more severe
                current = node_data.get("color", "grey")
                new_color = _color_for_severity(severity)
                if _severity_rank(severity) > _severity_rank(_color_to_severity(current)):
                    node_data["color"] = new_color

    # ─── Color any uncoupled nodes green ─────────────────────────────────────
    for nid, data in G.nodes(data=True):
        if data.get("color") == "grey" and not data.get("findings"):
            data["color"] = "green"

    return G


def _color_to_severity(color: str) -> str:
    """Round-trip helper: color → worst severity it represents."""
    return {"red": "HIGH", "orange": "MEDIUM", "yellow": "LOW"}.get(color, "INFO")


# ── Cytoscape.js serialization ────────────────────────────────────────────────

def graph_to_cytoscape(G) -> tuple[list[dict], list[dict]]:
    """
    Convert a networkx DiGraph to Cytoscape.js-compatible node/edge lists.

    Returns:
        nodes : list[dict]  — each with id, label, type, color, findings_count, cvss_max
        edges : list[dict]  — each with source, target, label
    """
    if G is None or not _HAS_NX:
        return [], []

    nodes = []
    for nid, data in G.nodes(data=True):
        nodes.append({
            "id": str(nid),
            "label": str(data.get("label", nid)),
            "type": str(data.get("type", "file")),
            "color": str(data.get("color", "grey")),
            "findings_count": len(data.get("findings", [])),
            "cvss_max": float(data.get("cvss_max", 0.0)),
        })

    edges = []
    for src, tgt, data in G.edges(data=True):
        edges.append({
            "source": str(src),
            "target": str(tgt),
            "label": str(data.get("label", "")),
        })

    return nodes, edges
