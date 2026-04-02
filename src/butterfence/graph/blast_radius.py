"""
Blast-radius analysis for the ButterFence security graph.

Given a starting node (typically a CRITICAL/HIGH finding), performs a BFS
over the loaded graph and classifies every reachable node as:

  red    — the start node itself + direct neighbours that are also vulnerable
  orange — transitively reachable nodes (depth > 1 from start)
  green  — nodes in the graph that are NOT reachable from start

The classification uses edges in both directions (in + out) so that
"upstream" callers of a vulnerable function are also flagged.

Public API
----------
  compute_blast_radius(nodes, edges, start_node_id)
      -> dict with keys: node_id, red, orange, green, total_affected
"""

from __future__ import annotations

import logging
from collections import deque
from typing import Any

logger = logging.getLogger(__name__)

try:
    import networkx as nx
    _HAS_NX = True
except ImportError:
    _HAS_NX = False
    nx = None  # type: ignore


# ── Severity helpers ──────────────────────────────────────────────────────────

def _is_vulnerable(node_data: dict) -> bool:
    """True if the node has at least one CRITICAL or HIGH finding."""
    findings = node_data.get("findings", [])
    if isinstance(findings, list):
        return any(
            f.get("severity", "").upper() in ("CRITICAL", "HIGH")
            for f in findings
        )
    return node_data.get("color", "grey") in ("red",)


# ── BFS core ──────────────────────────────────────────────────────────────────

def _bfs_reachable(
    G,
    start: str,
    *,
    follow_in: bool = True,
    follow_out: bool = True,
    max_depth: int = 10,
) -> dict[str, int]:
    """
    BFS over G from *start* following out-edges and optionally in-edges.

    Returns:
        dict mapping node_id → depth (0 = start node).
    """
    visited: dict[str, int] = {start: 0}
    queue: deque[tuple[str, int]] = deque([(start, 0)])

    while queue:
        node, depth = queue.popleft()
        if depth >= max_depth:
            continue
        neighbours: list[str] = []
        if follow_out and G.has_node(node):
            neighbours.extend(list(G.successors(node)))
        if follow_in and G.has_node(node):
            neighbours.extend(list(G.predecessors(node)))
        for nb in neighbours:
            if nb not in visited:
                visited[nb] = depth + 1
                queue.append((nb, depth + 1))

    return visited


# ── Public API ────────────────────────────────────────────────────────────────

def compute_blast_radius(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    start_node_id: str,
) -> dict[str, Any]:
    """
    Compute blast radius from *start_node_id*.

    Args:
        nodes:          Node dicts from graph store (id, label, type, color, …).
        edges:          Edge dicts from graph store (source, target, label).
        start_node_id:  ID of the starting (vulnerable) node.

    Returns:
        dict with keys: node_id, red, orange, green, total_affected
    """
    result = {
        "node_id": start_node_id,
        "red": [],
        "orange": [],
        "green": [],
        "total_affected": 0,
    }

    if not nodes:
        return result

    # ─── Rebuild networkx graph from stored dicts ─────────────────────────────
    if not _HAS_NX:
        logger.warning("networkx not available — blast radius unavailable")
        return result

    G = nx.DiGraph()
    node_index = {n["id"]: n for n in nodes}

    for n in nodes:
        G.add_node(
            n["id"],
            color=n.get("color", "grey"),
            findings=n.get("findings", []),
            cvss_max=n.get("cvss_max", 0.0),
        )

    for e in edges:
        src, tgt = e.get("source", ""), e.get("target", "")
        if src and tgt:
            G.add_edge(src, tgt, label=e.get("label", ""))

    if start_node_id not in G:
        logger.debug("start_node_id '%s' not in graph", start_node_id)
        return result

    # ─── BFS outward + inward from start ──────────────────────────────────────
    reachable = _bfs_reachable(G, start_node_id, follow_in=True, follow_out=True)

    all_node_ids = set(G.nodes())
    reachable_ids = set(reachable.keys())

    # Classify
    red: list[str] = []
    orange: list[str] = []
    green: list[str] = []

    for nid, depth in reachable.items():
        ndata = G.nodes[nid]
        if nid == start_node_id:
            red.append(nid)
        elif depth == 1 and _is_vulnerable(ndata):
            # Direct neighbor that is itself vulnerable → also red
            red.append(nid)
        elif depth == 1:
            # Direct neighbour but not themselves vulnerable
            orange.append(nid)
        else:
            # Transitively reachable
            orange.append(nid)

    # Everything not reachable is green
    for nid in all_node_ids - reachable_ids:
        green.append(nid)

    result["red"] = sorted(red)
    result["orange"] = sorted(orange)
    result["green"] = sorted(green)
    result["total_affected"] = len(red) + len(orange)

    return result
