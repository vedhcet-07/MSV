#!/usr/bin/env python3
"""
ButterFence Cloud — Database Migration Runner
Applies supabase/schema.sql against the Supabase Postgres database.

Usage:
    python scripts/migrate.py

Requires:
    SUPABASE_DB_URL  — postgresql://postgres:<password>@db.<project>.supabase.co:5432/postgres
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# ── locate schema file ────────────────────────────────────────────────────────
REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_FILE = REPO_ROOT / "supabase" / "schema.sql"


def get_db_url() -> str:
    db_url = os.environ.get("SUPABASE_DB_URL", "")
    if not db_url:
        # Try loading from .env in repo root
        env_file = REPO_ROOT / ".env"
        if env_file.exists():
            for line in env_file.read_text().splitlines():
                line = line.strip()
                if line.startswith("SUPABASE_DB_URL="):
                    db_url = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
    return db_url


def run_migration() -> None:
    db_url = get_db_url()
    if not db_url:
        print(
            "[ERROR] SUPABASE_DB_URL is not set.\n"
            "Either set the environment variable or add it to your .env file.\n"
            "Alternatively, paste supabase/schema.sql directly in the Supabase SQL Editor."
        )
        sys.exit(1)

    if not SCHEMA_FILE.exists():
        print(f"[ERROR] Schema file not found: {SCHEMA_FILE}")
        sys.exit(1)

    sql = SCHEMA_FILE.read_text(encoding="utf-8")

    try:
        import psycopg2  # type: ignore
    except ImportError:
        print("[ERROR] psycopg2-binary is not installed. Run: pip install psycopg2-binary")
        sys.exit(1)

    print(f"Connecting to Supabase Postgres...")
    try:
        conn = psycopg2.connect(db_url, connect_timeout=15)
        conn.autocommit = True
    except Exception as exc:
        print(f"[ERROR] Could not connect: {exc}")
        sys.exit(1)

    print(f"Applying schema from {SCHEMA_FILE.name} ...")
    try:
        with conn.cursor() as cur:
            cur.execute(sql)
        print("Schema applied successfully.")
    except Exception as exc:
        print(f"[ERROR] Migration failed: {exc}")
        conn.close()
        sys.exit(1)
    finally:
        conn.close()

    # ── verify tables exist ───────────────────────────────────────────────────
    print("\nVerifying tables...")
    try:
        conn2 = psycopg2.connect(db_url, connect_timeout=15)
        with conn2.cursor() as cur:
            cur.execute(
                """
                SELECT table_name
                FROM information_schema.tables
                WHERE table_schema = 'public'
                  AND table_name IN ('profiles', 'cloud_findings')
                ORDER BY table_name;
                """
            )
            found = [row[0] for row in cur.fetchall()]
        conn2.close()
    except Exception as exc:
        print(f"[WARN] Could not verify: {exc}")
        return

    expected = {"profiles", "cloud_findings"}
    missing = expected - set(found)
    if missing:
        print(f"[WARN] Tables still missing: {missing}")
    else:
        print(f"  ✓ profiles")
        print(f"  ✓ cloud_findings")
        print("\nPhase 1 — Supabase schema is ready.")


if __name__ == "__main__":
    run_migration()
