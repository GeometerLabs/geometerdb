-- Purpose: Idempotent PostgreSQL schema upgrade from v0.1.0-alpha (16 tables) to v2 (17 tables + search_text + full 7-table subject erasure).
-- Architectural layer: crates/geometerdb-sql (PostgreSQL RLS persistence migration v2).

-- 1. Add v2 columns idempotently to pre-existing tables from v1
ALTER TABLE facts_eavt ADD COLUMN IF NOT EXISTS search_text TEXT;

ALTER TABLE quarantine ADD COLUMN IF NOT EXISTS subject_id TEXT;
ALTER TABLE quarantine ADD COLUMN IF NOT EXISTS erased BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE task_proposals ADD COLUMN IF NOT EXISTS created_fact_id TEXT;
ALTER TABLE task_proposals ADD COLUMN IF NOT EXISTS quarantine_id TEXT;
ALTER TABLE task_proposals ADD COLUMN IF NOT EXISTS erased BOOLEAN NOT NULL DEFAULT FALSE;

-- 2. Durable prepared_actions ledger (table #17) + mandatory FORCE ROW LEVEL SECURITY
CREATE TABLE IF NOT EXISTS prepared_actions (
  tenant_id TEXT NOT NULL,
  prepared_action_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  delegated_subject_id TEXT,
  action_kind TEXT NOT NULL,
  target_entity_ids_json TEXT NOT NULL,
  args_digest TEXT,
  context_receipt_id TEXT NOT NULL,
  context_receipt_hash TEXT NOT NULL,
  context_envelope_json TEXT,
  acl_revision_prepared BIGINT NOT NULL,
  taxonomy_snapshot_id TEXT NOT NULL,
  memory_snapshot_id TEXT NOT NULL,
  preconditions_json TEXT NOT NULL,
  valid_until_ms BIGINT NOT NULL,
  source_enforcement_mode TEXT NOT NULL,
  status TEXT NOT NULL,
  action_receipt_id TEXT,
  created_at_ms BIGINT NOT NULL,
  finalized_at_ms BIGINT,
  PRIMARY KEY (tenant_id, prepared_action_id),
  UNIQUE (tenant_id, idempotency_key)
);

ALTER TABLE prepared_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE prepared_actions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON prepared_actions;
CREATE POLICY tenant_isolation ON prepared_actions USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON prepared_actions TO memory_app;

-- 3. Secondary subject-scoped indexes for erasure and lookup
CREATE INDEX IF NOT EXISTS idx_quarantine_tenant_subject
  ON quarantine (tenant_id, subject_id);

CREATE INDEX IF NOT EXISTS idx_task_proposals_tenant_subject
  ON task_proposals (tenant_id, subject_id);

CREATE INDEX IF NOT EXISTS idx_prepared_actions_tenant_subject
  ON prepared_actions (tenant_id, delegated_subject_id);
