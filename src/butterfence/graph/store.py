"""
Graph persistence layer — graph_data table.

Routes to SQLite (dev) or Supabase JSONB (prod) based on DB_BACKEND env var.

SQLite table: graph_data
  id          INTEGER PK AUTOINCREMENT
  user_id     TEXT
  scan_session TEXT
  nodes_json  TEXT  (JSON array)
  edges_json  TEXT  (JSON array)
  created_at  TEXT

Supabase table: graph_data
  id          BIGSERIAL PK
  user_id     UUID FK → auth.users
  scan_session TEXT
  nodes_json  JSONB
  edges_json  JSONB
  created_at  TIMESTAMPTZ

Public API
----------
  save_graph(user_id, nodes, edges, scan_session) -> None
  load_graph(user_id) -> tuple[list[dict], list[dict], str]
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


# ── Config ────────────────────────────────────────────────────────────────────

def _backend() -> str:
    return os.environ.get("DB_BACKEND", "sqlite").lower()


def _sqlite_db_path() -> Path:
    project_dir = Path(os.environ.get("BUTTERFENCE_PROJECT_DIR", Path.cwd()))
    return project_dir / ".butterfence" / "butterfence.db"


def _sqlite_connect() -> sqlite3.Connection:
    db_path = _sqlite_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    _ensure_table(conn)
    return conn


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS graph_data (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id      TEXT    NOT NULL DEFAULT '',
            scan_session TEXT    NOT NULL DEFAULT '',
            nodes_json   TEXT    NOT NULL DEFAULT '[]',
            edges_json   TEXT    NOT NULL DEFAULT '[]',
            created_at   TEXT    NOT NULL
                DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );
        CREATE INDEX IF NOT EXISTS idx_graph_user_id
            ON graph_data (user_id);
    """)
    conn.commit()


def _supabase_client():
    from supabase import create_client  # type: ignore
    return create_client(os.environ["SUPABASE_URL"], os.environ["SUPABASE_SERVICE_ROLE_KEY"])


# ── Public API ────────────────────────────────────────────────────────────────

def save_graph(
    user_id: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    scan_session: str = "",
) -> None:
    """Persist the graph for a user (upsert — replaces previous)."""
    nodes_json = json.dumps(nodes)
    edges_json = json.dumps(edges)

    try:
        if _backend() == "supabase":
            client = _supabase_client()
            # Delete old graph for this user, then insert new one
            client.table("graph_data").delete().eq("user_id", user_id).execute()
            client.table("graph_data").insert({
                "user_id": user_id,
                "scan_session": scan_session,
                "nodes_json": nodes,
                "edges_json": edges,
            }).execute()
            return

        # SQLite path
        conn = _sqlite_connect()
        try:
            conn.execute("DELETE FROM graph_data WHERE user_id = ?", (user_id,))
            conn.execute(
                """INSERT INTO graph_data (user_id, scan_session, nodes_json, edges_json)
                   VALUES (?, ?, ?, ?)""",
                (user_id, scan_session, nodes_json, edges_json),
            )
            conn.commit()
        finally:
            conn.close()

    except Exception as exc:
        logger.warning("save_graph failed: %s", exc)


def load_graph(user_id: str) -> tuple[list[dict], list[dict], str]:
    """
    Load the most recent graph for a user.

    Returns:
        (nodes, edges, scan_session) — all empty on miss or error.
    """
    try:
        if _backend() == "supabase":
            client = _supabase_client()
            resp = (
                client.table("graph_data")
                .select("*")
                .eq("user_id", user_id)
                .order("created_at", desc=True)
                .limit(1)
                .execute()
            )
            if not resp.data:
                return [], [], ""
            row = resp.data[0]
            nodes = row.get("nodes_json") or []
            edges = row.get("edges_json") or []
            session = row.get("scan_session", "")
            return (
                nodes if isinstance(nodes, list) else json.loads(nodes),
                edges if isinstance(edges, list) else json.loads(edges),
                session,
            )

        # SQLite path
        conn = _sqlite_connect()
        try:
            row = conn.execute(
                "SELECT * FROM graph_data WHERE user_id = ? ORDER BY created_at DESC LIMIT 1",
                (user_id,),
            ).fetchone()
            if not row:
                return [], [], ""
            return (
                json.loads(row["nodes_json"] or "[]"),
                json.loads(row["edges_json"] or "[]"),
                row["scan_session"] or "",
            )
        finally:
            conn.close()

    except Exception as exc:
        logger.warning("load_graph failed: %s", exc)
        return [], [], ""
