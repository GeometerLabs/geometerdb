-- Purpose: PostgreSQL schema upgrade v3 adding full preparation intent-digest binding, cached authorized facts, atomic reconciliation links, and clock provenance columns.
-- Architectural layer: crates/geometerdb-sql (PostgreSQL RLS persistence migration v3).

-- 1. Extend prepared_actions with intent digest, cached authorized facts, and reconciliation receipt link
ALTER TABLE prepared_actions ADD COLUMN IF NOT EXISTS intent_digest TEXT;
ALTER TABLE prepared_actions ADD COLUMN IF NOT EXISTS authorized_facts_json TEXT;
ALTER TABLE prepared_actions ADD COLUMN IF NOT EXISTS reconciled_receipt_id TEXT;

-- 2. Extend action_commits with prepared action link, clock metadata, and reconciliation supersession link
ALTER TABLE action_commits ADD COLUMN IF NOT EXISTS prepared_action_id TEXT;
ALTER TABLE action_commits ADD COLUMN IF NOT EXISTS received_at_ms BIGINT;
ALTER TABLE action_commits ADD COLUMN IF NOT EXISTS executed_at_ms BIGINT;
ALTER TABLE action_commits ADD COLUMN IF NOT EXISTS clock_source TEXT;
ALTER TABLE action_commits ADD COLUMN IF NOT EXISTS supersedes_receipt_id TEXT;

-- 3. Indexes supporting prepared-action commit history and reconciliation lookup
CREATE INDEX IF NOT EXISTS idx_action_commits_prepared
  ON action_commits (tenant_id, prepared_action_id);

CREATE INDEX IF NOT EXISTS idx_action_commits_supersedes
  ON action_commits (tenant_id, supersedes_receipt_id);

-- 4. Ensure non-owner application role can read schema_migrations version state
GRANT SELECT ON schema_migrations TO memory_app;
