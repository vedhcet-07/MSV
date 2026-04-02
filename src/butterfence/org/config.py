"""
Org policy config loader and formatter.

Handles:
 - Parsing org-policy.yaml / org-policy.json from disk
 - Loading a user's policy from the DB (SQLite or Supabase)
 - Persisting a policy to the DB
 - Formatting a policy into an LLM-injectable context string
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
from pathlib import Path

from butterfence.org.schema import OrgPolicy

logger = logging.getLogger(__name__)

# ── File parsing ──────────────────────────────────────────────────────────────

def parse_policy_file(path: str | Path) -> OrgPolicy:
    """
    Load and validate an org-policy YAML or JSON file.

    Supports: .yaml, .yml, .json

    Raises:
        FileNotFoundError: if the path does not exist
        ValueError: if the file fails Pydantic validation
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Policy file not found: {p}")

    text = p.read_text(encoding="utf-8")

    if p.suffix in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore
            data = yaml.safe_load(text)
        except ImportError:
            # PyYAML not installed — fall back to simple regex-free YAML parser
            raise ImportError(
                "PyYAML is required for YAML policy files. pip install pyyaml"
            )
    elif p.suffix == ".json":
        data = json.loads(text)
    else:
        raise ValueError(f"Unsupported policy file format: {p.suffix}")

    if not isinstance(data, dict):
        raise ValueError("Policy file must be a YAML/JSON object (mapping)")

    return OrgPolicy.from_dict(data)


def parse_policy_dict(data: dict) -> OrgPolicy:
    """Validate a raw dict (e.g. from API request body) into an OrgPolicy."""
    return OrgPolicy.from_dict(data)


# ── DB persistence helpers ────────────────────────────────────────────────────

def _sqlite_db_path() -> Path:
    """Resolve the SQLite DB path (same root as cloud_db.py)."""
    project_dir = Path(os.environ.get("BUTTERFENCE_PROJECT_DIR", Path.cwd()))
    return project_dir / ".butterfence" / "butterfence.db"


def _sqlite_ensure_org_table(conn: sqlite3.Connection) -> None:
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS org_policies (
            user_id     TEXT PRIMARY KEY,
            org_name    TEXT NOT NULL DEFAULT '',
            policy_json TEXT NOT NULL DEFAULT '{}',
            updated_at  TEXT NOT NULL
                            DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );
    """)
    conn.commit()


def _sqlite_connect() -> sqlite3.Connection:
    db_path = _sqlite_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    _sqlite_ensure_org_table(conn)
    return conn


def _backend() -> str:
    return os.environ.get("DB_BACKEND", "sqlite").lower()


def _supabase_client():
    from supabase import create_client  # type: ignore
    return create_client(
        os.environ["SUPABASE_URL"],
        os.environ["SUPABASE_SERVICE_ROLE_KEY"],
    )


# ── Public DB API ─────────────────────────────────────────────────────────────

def save_org_policy(user_id: str, policy: OrgPolicy) -> bool:
    """
    Persist an OrgPolicy for a user.

    Returns True on success, False on failure (never raises).
    """
    try:
        policy_json = json.dumps(policy.to_dict(), ensure_ascii=False)

        if _backend() == "supabase":
            client = _supabase_client()
            client.table("org_policies").upsert({
                "user_id": user_id,
                "org_name": policy.org_name,
                "policy_json": policy_json,
            }).execute()
            return True

        conn = _sqlite_connect()
        try:
            conn.execute(
                """INSERT INTO org_policies (user_id, org_name, policy_json)
                   VALUES (?, ?, ?)
                   ON CONFLICT(user_id) DO UPDATE SET
                       org_name = excluded.org_name,
                       policy_json = excluded.policy_json,
                       updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                """,
                (user_id, policy.org_name, policy_json),
            )
            conn.commit()
        finally:
            conn.close()
        return True

    except Exception as exc:
        logger.warning("save_org_policy failed for user %s: %s", user_id, exc)
        return False


def load_org_policy(user_id: str) -> OrgPolicy | None:
    """
    Load a user's OrgPolicy from the DB.

    Returns None if no policy exists for this user.
    Returns None on any error (never raises).
    """
    try:
        if _backend() == "supabase":
            client = _supabase_client()
            resp = (
                client.table("org_policies")
                .select("policy_json")
                .eq("user_id", user_id)
                .limit(1)
                .execute()
            )
            if not resp.data:
                return None
            return parse_policy_dict(json.loads(resp.data[0]["policy_json"]))

        conn = _sqlite_connect()
        try:
            row = conn.execute(
                "SELECT policy_json FROM org_policies WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if not row:
                return None
            return parse_policy_dict(json.loads(row["policy_json"]))
        finally:
            conn.close()

    except Exception as exc:
        logger.debug("load_org_policy failed for user %s: %s", user_id, exc)
        return None


# ── LLM context formatting ────────────────────────────────────────────────────

def format_policy_context(policy: OrgPolicy) -> str:
    """
    Format an OrgPolicy into a compact, LLM-injectable context string.

    The output is prepended to every ask_llm() call (when user_id is provided).
    Kept short to minimise token cost — bullet points only.
    """
    lines: list[str] = []

    if policy.org_name:
        lines.append(f"Organisation: {policy.org_name}")
    if policy.language:
        lines.append(f"Primary language: {policy.language}")

    if policy.banned_patterns:
        lines.append("\nBanned patterns (flag any match as HIGH or above):")
        for pat in policy.banned_patterns:
            lines.append(f"  - regex: {pat}")

    if policy.approved_libraries:
        lines.append("\nApproved libraries (skip supply-chain warnings for these):")
        for lib in policy.approved_libraries:
            lines.append(f"  - {lib}")

    if policy.custom_rules:
        lines.append("\nCustom detection rules:")
        for rule in policy.custom_rules:
            lines.append(
                f"  [{rule.severity}] {rule.name}: "
                f"pattern={rule.pattern!r} in files={rule.files}"
                + (f" — {rule.message}" if rule.message else "")
            )

    if policy.severity_overrides:
        lines.append("\nSeverity overrides (use these instead of defaults):")
        for title_prefix, sev in policy.severity_overrides.items():
            lines.append(f"  '{title_prefix}' → {sev}")

    if policy.coding_style_notes:
        lines.append(f"\nCoding style requirements:\n{policy.coding_style_notes.strip()}")

    return "\n".join(lines)
