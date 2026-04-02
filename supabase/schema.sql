-- ============================================================
-- ButterFence Cloud — Supabase Schema
-- Run this entire file in your Supabase SQL Editor.
-- Project: Settings → SQL Editor → New Query → paste → Run
-- ============================================================

-- ─────────────────────────────────────────────────────────────
-- 1. PROFILES
--    Lightweight user record auto-created on Supabase signup.
--    Linked to auth.users via UUID FK.
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS profiles (
    id         UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    email      TEXT UNIQUE NOT NULL,
    llm_provider TEXT DEFAULT 'bedrock',   -- user's preferred LLM provider
    created_at TIMESTAMPTZ DEFAULT now()
);

-- Auto-create a profile row each time someone signs up
CREATE OR REPLACE FUNCTION handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    INSERT INTO public.profiles (id, email)
    VALUES (NEW.id, NEW.email)
    ON CONFLICT (id) DO NOTHING;
    RETURN NEW;
END;
$$;

-- Drop trigger first if it already exists (safe re-run)
DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;

CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW
    EXECUTE FUNCTION handle_new_user();


-- ─────────────────────────────────────────────────────────────
-- 2. CLOUD_FINDINGS
--    Stores all scan results: IaC, IAM, and code findings.
--    Every row is owned by one authenticated user.
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS cloud_findings (
    id           BIGSERIAL PRIMARY KEY,
    user_id      UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    scan_session TEXT,                         -- groups findings from one scan run
    type         TEXT NOT NULL                 -- 'iac' | 'iam' | 'code'
                     CHECK (type IN ('iac', 'iam', 'code')),
    severity     TEXT NOT NULL                 -- 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
                     CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    resource     TEXT NOT NULL,                -- e.g. "aws_s3_bucket.demo"
    title        TEXT NOT NULL,
    detail       TEXT DEFAULT '',
    cvss         NUMERIC(3, 1) DEFAULT 0.0,    -- e.g. 9.8
    fix          TEXT DEFAULT '',
    file         TEXT DEFAULT '',
    line         INTEGER DEFAULT 0,
    created_at   TIMESTAMPTZ DEFAULT now()
);

-- Index for common queries (user + type + severity filters)
CREATE INDEX IF NOT EXISTS idx_cloud_findings_user_id
    ON cloud_findings (user_id);

CREATE INDEX IF NOT EXISTS idx_cloud_findings_user_type
    ON cloud_findings (user_id, type);

CREATE INDEX IF NOT EXISTS idx_cloud_findings_user_severity
    ON cloud_findings (user_id, severity);

CREATE INDEX IF NOT EXISTS idx_cloud_findings_scan_session
    ON cloud_findings (scan_session);


-- ─────────────────────────────────────────────────────────────
-- 3. ROW LEVEL SECURITY (RLS)
--    Users can only see/modify their own rows.
--    FastAPI also enforces user_id ownership — RLS is an
--    extra safety net.
-- ─────────────────────────────────────────────────────────────

-- profiles RLS
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "profiles_own" ON profiles;
CREATE POLICY "profiles_own"
    ON profiles
    FOR ALL
    USING (id = auth.uid());

-- cloud_findings RLS
ALTER TABLE cloud_findings ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "findings_own" ON cloud_findings;
CREATE POLICY "findings_own"
    ON cloud_findings
    FOR ALL
    USING (user_id = auth.uid());


-- ─────────────────────────────────────────────────────────────
-- 4. HELPER VIEWS
-- ─────────────────────────────────────────────────────────────

-- Per-user summary: count by severity
CREATE OR REPLACE VIEW findings_summary AS
SELECT
    user_id,
    type,
    severity,
    COUNT(*) AS total,
    ROUND(AVG(cvss)::NUMERIC, 1) AS avg_cvss,
    MAX(created_at) AS last_seen
FROM cloud_findings
GROUP BY user_id, type, severity;

-- Recent scans (latest scan_session per user)
CREATE OR REPLACE VIEW recent_scans AS
SELECT DISTINCT ON (user_id, scan_session)
    user_id,
    scan_session,
    COUNT(*) OVER (PARTITION BY user_id, scan_session) AS finding_count,
    MAX(created_at) OVER (PARTITION BY user_id, scan_session) AS scanned_at
FROM cloud_findings
ORDER BY user_id, scan_session, created_at DESC;

-- ─────────────────────────────────────────────────────────────
-- Done.
-- ─────────────────────────────────────────────────────────────


-- ─────────────────────────────────────────────────────────────
-- 5. ORG_POLICIES  (Phase 6.5)
--    One policy row per user (upsert on update).
--    Stores the full OrgPolicy JSON blob.
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS org_policies (
    user_id     UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    org_name    TEXT NOT NULL DEFAULT '',
    policy_json JSONB NOT NULL DEFAULT '{}',
    updated_at  TIMESTAMPTZ DEFAULT now()
);

ALTER TABLE org_policies ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "org_policies_own" ON org_policies;
CREATE POLICY "org_policies_own"
    ON org_policies
    FOR ALL
    USING (user_id = auth.uid());

-- Index for fast user lookup (PK already covers this, but explicit for clarity)
CREATE INDEX IF NOT EXISTS idx_org_policies_user_id
    ON org_policies (user_id);


-- ─────────────────────────────────────────────────────────────
-- 6. GRAPH_DATA  (Phase 9.5)
--    Stores the most recent security graph per user.
--    nodes_json / edges_json are JSONB arrays of Cytoscape.js
--    node/edge objects, persisted by the graph builder.
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS graph_data (
    id           BIGSERIAL PRIMARY KEY,
    user_id      UUID        NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    scan_session TEXT        NOT NULL DEFAULT '',
    nodes_json   JSONB       NOT NULL DEFAULT '[]',  -- GraphNodeSchema[]
    edges_json   JSONB       NOT NULL DEFAULT '[]',  -- GraphEdgeSchema[]
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Keep only the latest graph per user (the API deletes old rows before insert)
CREATE INDEX IF NOT EXISTS idx_graph_data_user_id
    ON graph_data (user_id);

CREATE INDEX IF NOT EXISTS idx_graph_data_created_at
    ON graph_data (user_id, created_at DESC);

-- RLS: users can only see/modify their own graph
ALTER TABLE graph_data ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "graph_data_own" ON graph_data;
CREATE POLICY "graph_data_own"
    ON graph_data
    FOR ALL
    USING (user_id = auth.uid());

-- Auto-update updated_at on any row change
CREATE OR REPLACE FUNCTION update_graph_data_updated_at()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_graph_data_updated_at ON graph_data;
CREATE TRIGGER trg_graph_data_updated_at
    BEFORE UPDATE ON graph_data
    FOR EACH ROW
    EXECUTE FUNCTION update_graph_data_updated_at();
