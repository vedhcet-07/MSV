"""
Attack path simulator for the ButterFence security graph.

Given a start node (usually the entry point of the attacker — e.g. a
publicly accessible resource or a compromised IAM key), the simulator:

  1. Uses BFS/shortest-path to find the highest-severity reachable node
     (the "crown jewel" target).
  2. Computes the shortest attack path between start and target via
     networkx.shortest_path.
  3. Generates a step-by-step narrative using ask_llm().

If the LLM is unavailable or the graph is empty, a deterministic
fallback narrative is returned so the API never fails silently.

Public API
----------
  simulate_attack_path(nodes, edges, start_node_id, user_id) -> dict
      keys: start_node, path, narrative
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

try:
    import networkx as nx
    _HAS_NX = True
except ImportError:
    _HAS_NX = False
    nx = None  # type: ignore


# ── Severity helpers ──────────────────────────────────────────────────────────

_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _node_severity_rank(node_data: dict) -> int:
    findings = node_data.get("findings", [])
    if not findings:
        # Use color as fallback
        color = node_data.get("color", "grey")
        return {"red": 3, "orange": 2, "yellow": 1}.get(color, 0)
    return max((_RANK.get(f.get("severity", "").upper(), 0) for f in findings), default=0)


# ── Path finder ───────────────────────────────────────────────────────────────

def _find_attack_path(
    G,
    start: str,
) -> tuple[str, list[str]]:
    """
    Find the shortest path from *start* to the highest-severity reachable node.

    Returns:
        (target_node_id, path_list)   — path includes start and target.
        If no path found, returns (start, [start]).
    """
    if start not in G:
        return start, [start]

    # BFS to find all reachable nodes and their severity
    reachable = nx.single_source_shortest_path(G, start)

    # Score each reachable node by its severity rank × distance-penalty
    best_target = start
    best_score = -1
    for nid, path in reachable.items():
        if nid == start:
            continue
        rank = _node_severity_rank(G.nodes[nid])
        # Penalise very long paths slightly so nearby critical nodes win
        distance_penalty = 1.0 / (len(path) ** 0.3)
        score = rank * distance_penalty
        if score > best_score:
            best_score = score
            best_target = nid

    path = reachable.get(best_target, [start])
    return best_target, list(path)


# ── LLM narrative ─────────────────────────────────────────────────────────────

def _build_prompt(path: list[str], node_index: dict[str, dict]) -> str:
    steps = []
    for i, nid in enumerate(path):
        ndata = node_index.get(nid, {})
        findings = ndata.get("findings", [])
        severity = findings[0].get("severity", "UNKNOWN") if findings else "CLEAN"
        title = findings[0].get("title", "") if findings else ""
        step = f"  Step {i+1}: [{severity}] {nid}"
        if title:
            step += f" — {title}"
        steps.append(step)

    steps_text = "\n".join(steps)
    return (
        "You are a cloud security expert. An attacker is moving through a cloud infrastructure.\n\n"
        f"Attack path ({len(path)} steps):\n{steps_text}\n\n"
        "Write a concise (3–5 sentences) attack narrative in first-person attacker voice, "
        "explaining exactly how each step enables the next, what data or privilege is gained, "
        "and what the final impact is. Be technical and specific."
    )


def _fallback_narrative(path: list[str], node_index: dict[str, dict]) -> str:
    """Deterministic narrative used when LLM is unavailable."""
    if len(path) <= 1:
        return (
            f"Starting node '{path[0] if path else 'unknown'}' is directly vulnerable. "
            "No lateral movement required — the attacker has immediate access to the target resource."
        )

    steps = []
    for i, nid in enumerate(path):
        ndata = node_index.get(nid, {})
        findings = ndata.get("findings", [])
        if findings:
            f = findings[0]
            steps.append(
                f"Step {i+1}: {nid} — {f.get('severity')} — {f.get('title', '')}"
            )
        else:
            steps.append(f"Step {i+1}: {nid} (pivot point)")

    return (
        f"Attacker begins at '{path[0]}' and traverses {len(path)-1} hop(s) "
        f"to reach '{path[-1]}'. Path: " + " → ".join(path) + ". "
        "Each hop exploits a dependency or excessive IAM permission to progress laterally. "
        "Detailed steps: " + "; ".join(steps) + "."
    )


# ── Public API ────────────────────────────────────────────────────────────────

def simulate_attack_path(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    start_node_id: str,
    user_id: str = "",
) -> dict[str, Any]:
    """
    Simulate an attacker moving from *start_node_id* through the graph.

    Args:
        nodes:         Node dicts from graph store.
        edges:         Edge dicts from graph store.
        start_node_id: Entry point node.
        user_id:       Supabase user UUID (for org-context in LLM call).

    Returns:
        dict with keys: start_node, path, narrative
    """
    result: dict[str, Any] = {
        "start_node": start_node_id,
        "path": [start_node_id] if start_node_id else [],
        "narrative": "",
    }

    if not nodes or not _HAS_NX:
        if not _HAS_NX:
            result["narrative"] = (
                "networkx is not installed — attack simulation unavailable. "
                "Run: pip install networkx"
            )
        return result

    # ─── Rebuild graph ────────────────────────────────────────────────────────
    G = nx.DiGraph()
    node_index: dict[str, dict] = {}

    for n in nodes:
        nid = n["id"]
        G.add_node(nid, **{k: v for k, v in n.items() if k != "id"})
        node_index[nid] = n

    for e in edges:
        src, tgt = e.get("source", ""), e.get("target", "")
        if src and tgt:
            G.add_edge(src, tgt, label=e.get("label", ""))

    if start_node_id not in G:
        result["narrative"] = (
            f"Node '{start_node_id}' not found in the graph. "
            "Run a graph build first."
        )
        return result

    # ─── Find path ────────────────────────────────────────────────────────────
    target, path = _find_attack_path(G, start_node_id)
    result["path"] = path

    # ─── Generate narrative ───────────────────────────────────────────────────
    prompt = _build_prompt(path, node_index)
    narrative = ""

    try:
        from butterfence.llm import ask_llm  # type: ignore
        narrative = ask_llm(
            prompt,
            max_tokens=300,
            include_context=False,   # no extra RAG needed here
            user_id=user_id or None,
        )
    except Exception as exc:
        logger.debug("LLM unavailable for attack simulation: %s", exc)

    if not narrative:
        narrative = _fallback_narrative(path, node_index)

    result["narrative"] = narrative
    return result
