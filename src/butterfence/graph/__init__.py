"""
ButterFence Security Graph — public API.

This module exposes the four functions called by cloud_routes.py:

  build_graph(code_content, iac_content, user_id, **kw) -> GraphDataResponse dict
  get_graph_data(user_id) -> GraphDataResponse dict
  get_blast_radius(node_id, user_id) -> BlastRadiusResponse dict
  simulate_attack(node_id, user_id) -> AttackSimResponse dict

Route stubs in cloud_routes.py do:
  from butterfence.graph import build_graph, get_graph_data, ...

Design
------
- builder   : parses code + IaC + findings → networkx DiGraph → Cytoscape dicts
- store     : save/load graph dicts from SQLite (dev) or Supabase JSONB (prod)
- blast_radius : BFS classification → red/orange/green sets
- simulator : BFS shortest-path + LLM narrative
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

logger = logging.getLogger(__name__)

__all__ = ["build_graph", "get_graph_data", "get_blast_radius", "simulate_attack"]


# ── build_graph ───────────────────────────────────────────────────────────────

def build_graph(
    code_content: str = "",
    iac_content: str = "",
    user_id: str = "",
    *,
    code_filename: str = "code.py",
    iac_filename: str = "main.tf",
    findings: list[dict] | None = None,
) -> dict[str, Any]:
    """
    Build a security graph from source code + IaC + prior scan findings.

    Persists the graph to the DB so get_graph_data() can retrieve it later.

    Returns a GraphDataResponse-compatible dict:
        { nodes: [...], edges: [...], scan_session: "..." }
    """
    from butterfence.graph.builder import build_graph_nx, graph_to_cytoscape
    from butterfence.graph.store import save_graph

    # Pull any existing findings from the cloud_db for enrichment
    if findings is None:
        try:
            from butterfence.cloud_db import get_cloud_findings
            rows = get_cloud_findings(user_id=user_id, limit=500)
            findings = [dict(r) for r in rows]
        except Exception as exc:
            logger.debug("Could not load prior findings: %s", exc)
            findings = []

    G = build_graph_nx(
        code_content=code_content,
        code_filename=code_filename,
        iac_content=iac_content,
        iac_filename=iac_filename,
        findings=findings,
    )

    nodes, edges = graph_to_cytoscape(G)
    session = str(uuid.uuid4())[:8]

    # Persist
    try:
        save_graph(user_id, nodes, edges, scan_session=session)
    except Exception as exc:
        logger.warning("Failed to persist graph: %s", exc)

    return {"nodes": nodes, "edges": edges, "scan_session": session}


# ── get_graph_data ────────────────────────────────────────────────────────────

def get_graph_data(user_id: str = "") -> dict[str, Any]:
    """
    Return the most recently built graph for *user_id*.

    Returns a GraphDataResponse-compatible dict.
    Returns empty nodes/edges if no graph has been built yet.
    """
    from butterfence.graph.store import load_graph

    nodes, edges, session = load_graph(user_id)
    return {"nodes": nodes, "edges": edges, "scan_session": session or None}


# ── get_blast_radius ──────────────────────────────────────────────────────────

def get_blast_radius(node_id: str, user_id: str = "") -> dict[str, Any]:
    """
    BFS from *node_id* and classify all reachable nodes as red/orange/green.

    Returns a BlastRadiusResponse-compatible dict.
    """
    from butterfence.graph.store import load_graph
    from butterfence.graph.blast_radius import compute_blast_radius

    nodes, edges, _ = load_graph(user_id)

    if not nodes:
        # No graph built yet — return a minimal result
        return {
            "node_id": node_id,
            "red": [],
            "orange": [],
            "green": [],
            "total_affected": 0,
        }

    return compute_blast_radius(nodes, edges, node_id)


# ── simulate_attack ───────────────────────────────────────────────────────────

def simulate_attack(node_id: str, user_id: str = "") -> dict[str, Any]:
    """
    Simulate an attacker starting at *node_id* and moving toward the
    highest-severity target, then generate an LLM narrative.

    Returns an AttackSimResponse-compatible dict.
    """
    from butterfence.graph.store import load_graph
    from butterfence.graph.simulator import simulate_attack_path

    nodes, edges, _ = load_graph(user_id)

    if not nodes:
        return {
            "start_node": node_id,
            "path": [],
            "narrative": (
                "No graph available — run POST /api/graph/build first "
                "to generate a security graph."
            ),
        }

    return simulate_attack_path(nodes, edges, node_id, user_id=user_id)
