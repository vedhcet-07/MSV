"""
Cloud DB abstraction layer — `cloud_findings` table.

Routes to either SQLite (dev) or Supabase (prod) based on DB_BACKEND env var.

  DB_BACKEND=sqlite   → SQLite file at .butterfence/butterfence.db  (default)
  DB_BACKEND=supabase → Supabase Postgres via service role key

Existing database.py (for threats/rules/audit_log) is NOT touched.

Public API
----------
  insert_cloud_finding(finding: CloudFinding) -> int | str
  get_cloud_findings(user_id, type, severity, limit, page) -> list[dict]
  count_cloud_findings(user_id, type, severity) -> int
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from pathlib import Path

from butterfence.cloud_types import CloudFinding

logger = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────

def _backend() -> str:
    """Return 'supabase' or 'sqlite' based on DB_BACKEND env var."""
    return os.environ.get("DB_BACKEND", "sqlite").lower()


# ── SQLite helpers ─────────────────────────────────────────────────────────────

def _sqlite_db_path() -> Path:
    """Resolve the SQLite DB path, same root used by database.py."""
    project_dir = Path(os.environ.get("BUTTERFENCE_PROJECT_DIR", Path.cwd()))
    return project_dir / ".butterfence" / "butterfence.db"


def _sqlite_ensure_table(conn: sqlite3.Connection) -> None:
    """Create cloud_findings table in the SQLite DB if it doesn't exist."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS cloud_findings (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     TEXT    NOT NULL DEFAULT '',
            type        TEXT    NOT NULL,
            severity    TEXT    NOT NULL,
            resource    TEXT    NOT NULL DEFAULT '',
            title       TEXT    NOT NULL DEFAULT '',
            detail      TEXT    NOT NULL DEFAULT '',
            cvss        REAL    NOT NULL DEFAULT 0.0,
            fix         TEXT    NOT NULL DEFAULT '',
            file        TEXT    NOT NULL DEFAULT '',
            line        INTEGER NOT NULL DEFAULT 0,
            scan_session TEXT   NOT NULL DEFAULT '',
            created_at  TEXT    NOT NULL
                            DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );
        CREATE INDEX IF NOT EXISTS idx_cf_user_id
            ON cloud_findings (user_id);
        CREATE INDEX IF NOT EXISTS idx_cf_severity
            ON cloud_findings (severity);
    """)
    conn.commit()


def _sqlite_connect() -> sqlite3.Connection:
    db_path = _sqlite_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    _sqlite_ensure_table(conn)
    return conn


# ── Supabase helpers ───────────────────────────────────────────────────────────

def _supabase_client():
    """Return an authenticated Supabase client (service role)."""
    from supabase import create_client  # type: ignore
    url  = os.environ["SUPABASE_URL"]
    key  = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
    return create_client(url, key)


# ── Public API ─────────────────────────────────────────────────────────────────

def insert_cloud_finding(
    finding: CloudFinding,
    *,
    scan_session: str = "",
) -> int | str:
    """
    Persist a CloudFinding to the active backend.

    Returns the new row id (int for SQLite, str UUID for Supabase).
    Returns -1 on any error (never raises — callers are resilient).
    """
    try:
        row = {
            "user_id":      finding.user_id,
            "type":         finding.type,
            "severity":     finding.severity,
            "resource":     finding.resource,
            "title":        finding.title,
            "detail":       finding.detail,
            "cvss":         finding.cvss,
            "fix":          finding.fix,
            "file":         finding.file,
            "line":         finding.line,
            "scan_session": scan_session,
        }

        if _backend() == "supabase":
            client = _supabase_client()
            resp = client.table("cloud_findings").insert(row).execute()
            data = resp.data
            return data[0]["id"] if data else -1

        # SQLite path
        conn = _sqlite_connect()
        try:
            cur = conn.execute(
                """INSERT INTO cloud_findings
                   (user_id, type, severity, resource, title, detail,
                    cvss, fix, file, line, scan_session)
                   VALUES (:user_id, :type, :severity, :resource, :title,
                           :detail, :cvss, :fix, :file, :line, :scan_session)
                """,
                row,
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    except Exception as exc:
        logger.warning(
            "insert_cloud_finding failed (backend=%s, user_id=%s): %s",
            _backend(), finding.user_id, exc,
        )
        return -1


def insert_cloud_findings(
    findings: list[CloudFinding],
    *,
    scan_session: str = "",
) -> int:
    """Insert multiple findings. Returns count actually inserted."""
    inserted = 0
    for f in findings:
        result = insert_cloud_finding(f, scan_session=scan_session)
        if result != -1:
            inserted += 1
    return inserted


def get_cloud_findings(
    *,
    user_id: str = "",
    type: str | None = None,
    severity: str | None = None,
    limit: int = 100,
    page: int = 1,
) -> list[dict]:
    """
    Return cloud findings for a user (user-scoped always).

    Filters: type (iac|iam|code), severity (CRITICAL|HIGH|MEDIUM|LOW).
    Pagination: limit + page (1-indexed).
    """
    offset = (page - 1) * limit

    try:
        if _backend() == "supabase":
            client = _supabase_client()
            q = (
                client.table("cloud_findings")
                .select("*")
                .eq("user_id", user_id)
                .order("created_at", desc=True)
                .range(offset, offset + limit - 1)
            )
            if type:
                q = q.eq("type", type)
            if severity:
                q = q.eq("severity", severity)
            resp = q.execute()
            return resp.data or []

        # SQLite path
        conn = _sqlite_connect()
        try:
            query = "SELECT * FROM cloud_findings WHERE user_id = ?"
            params: list = [user_id]
            if type:
                query += " AND type = ?"
                params.append(type)
            if severity:
                query += " AND severity = ?"
                params.append(severity)
            query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    except Exception as exc:
        logger.warning("get_cloud_findings failed: %s", exc)
        return []


def count_cloud_findings(
    *,
    user_id: str = "",
    type: str | None = None,
    severity: str | None = None,
) -> int:
    """Return count of findings (for pagination headers)."""
    try:
        if _backend() == "supabase":
            client = _supabase_client()
            q = (
                client.table("cloud_findings")
                .select("id", count="exact")
                .eq("user_id", user_id)
            )
            if type:
                q = q.eq("type", type)
            if severity:
                q = q.eq("severity", severity)
            resp = q.execute()
            return resp.count or 0

        # SQLite path
        conn = _sqlite_connect()
        try:
            query = "SELECT COUNT(*) FROM cloud_findings WHERE user_id = ?"
            params: list = [user_id]
            if type:
                query += " AND type = ?"
                params.append(type)
            if severity:
                query += " AND severity = ?"
                params.append(severity)
            row = conn.execute(query, params).fetchone()
            return row[0] if row else 0
        finally:
            conn.close()

    except Exception as exc:
        logger.warning("count_cloud_findings failed: %s", exc)
        return 0
