# Supabase Setup — ButterFence Cloud

## Prerequisites

1. Create a project at [supabase.com](https://supabase.com) (free tier is fine).
2. Go to **Authentication → Providers** → Enable **Email** provider.
3. Copy the following values into your `.env` file:

| Env var | Where to find it |
|---|---|
| `SUPABASE_URL` | Settings → API → Project URL |
| `SUPABASE_ANON_KEY` | Settings → API → `anon` `public` key |
| `SUPABASE_SERVICE_ROLE_KEY` | Settings → API → `service_role` key (**keep secret**) |
| `SUPABASE_DB_URL` | Settings → Database → Connection string → URI mode |

Also copy `SUPABASE_URL` and `SUPABASE_ANON_KEY` into your `dashboard-react/.env.local`
as `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY`.

## Apply the Schema

### Option A — Supabase SQL Editor (recommended for hackathon)

1. Open your Supabase project → **SQL Editor → New Query**.
2. Paste the entire contents of [`schema.sql`](./schema.sql).
3. Click **Run**.
4. You should see: `Success. No rows returned.`

### Option B — Python migration runner

```powershell
# Requires SUPABASE_DB_URL in .env
python scripts/migrate.py
```

## What gets created

| Object | Purpose |
|---|---|
| `profiles` table | Auto-created on signup via trigger. Stores email + LLM preference. |
| `on_auth_user_created` trigger | Inserts a profile row whenever a new user signs up. |
| `cloud_findings` table | Stores all IaC / IAM / code scan results, owned by user. |
| RLS policies | Users can only read/write their own rows. |
| `findings_summary` view | Per-user severity breakdown. |
| `recent_scans` view | Latest scan session per user. |

## Verify

Run this in the SQL Editor after applying the schema:

```sql
SELECT table_name FROM information_schema.tables
WHERE table_schema = 'public'
ORDER BY table_name;
```

You should see: `cloud_findings`, `profiles`.
